package org.angryscan.bench

import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.angryscan.app.common.AppSettings
import org.angryscan.app.common.ScanSettings
import org.angryscan.app.common.UserSignatureSettings
import org.angryscan.app.scan.common.files.types.DOCXType
import org.angryscan.app.scan.common.files.types.IFileType
import org.angryscan.app.scan.common.files.types.TextType
import org.angryscan.app.scan.common.files.types.XLSXType
import org.angryscan.app.scan.common.files.types.ZIPType
import org.angryscan.common.engine.IScanEngine
import org.angryscan.common.engine.hyperscan.HyperScanEngine
import org.angryscan.common.engine.hyperscan.IHyperMatcher
import org.angryscan.common.engine.kotlin.IKotlinMatcher
import org.angryscan.common.engine.kotlin.KotlinEngine
import org.angryscan.common.extensions.Matchers
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.dsl.module
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.stream.Collectors
import kotlin.math.max
import kotlin.math.min
import kotlin.system.exitProcess

private enum class EngineMode(val cliName: String) {
    V1_CHAIN("v1-chain"),
    KOTLIN("kotlin")
}

private data class RunnerConfig(
    val inputPaths: List<Path>,
    val threads: Int,
    val warmup: Int,
    val iterations: Int,
    val engine: EngineMode,
    val requireKeywords: Boolean,
    val help: Boolean
)

private fun usageText(): String = """
    Usage: v1-file-runner [options] <corpus-dir-or-file>...

    Options:
      --threads=N                Fixed worker thread count (default: min(4, cpus))
      --warmup=N                 Warmup iterations before timing (default: 1, >= 0)
      --iterations=N             Measured iterations (default: 5, >= 1)
      --engine=MODE              Engine mode: v1-chain|kotlin (default: v1-chain)
      --require-keywords=BOOL    Require keyword context in matchers: true|false (default: true)
      -h, --help                 Show this help and exit
""".trimIndent()

private fun extractOption(args: Array<String>, index: Int, flag: String): Pair<String, Int> {
    val cur = args[index]
    val prefix = "$flag="
    if (cur.startsWith(prefix)) {
        return cur.substring(prefix.length) to index
    }
    if (index + 1 >= args.size) {
        throw IllegalArgumentException("Missing value for $flag")
    }
    return args[index + 1] to (index + 1)
}

private fun parseArgs(args: Array<String>): RunnerConfig {
    var threads = min(4, max(1, Runtime.getRuntime().availableProcessors()))
    var warmup = 1
    var iterations = 5
    var engine = EngineMode.V1_CHAIN
    var requireKeywords = true
    var help = false
    val inputs = mutableListOf<Path>()

    var i = 0
    while (i < args.size) {
        val arg = args[i]
        when {
            arg == "-h" || arg == "--help" -> help = true
            arg == "--threads" || arg.startsWith("--threads=") -> {
                val (v, next) = extractOption(args, i, "--threads")
                i = next
                threads = v.toIntOrNull()?.takeIf { it >= 1 }
                    ?: throw IllegalArgumentException("Invalid --threads value: '$v'")
            }
            arg == "--warmup" || arg.startsWith("--warmup=") -> {
                val (v, next) = extractOption(args, i, "--warmup")
                i = next
                warmup = v.toIntOrNull()?.takeIf { it >= 0 }
                    ?: throw IllegalArgumentException("Invalid --warmup value: '$v'")
            }
            arg == "--iterations" || arg.startsWith("--iterations=") -> {
                val (v, next) = extractOption(args, i, "--iterations")
                i = next
                iterations = v.toIntOrNull()?.takeIf { it >= 1 }
                    ?: throw IllegalArgumentException("Invalid --iterations value: '$v'")
            }
            arg == "--engine" || arg.startsWith("--engine=") -> {
                val (v, next) = extractOption(args, i, "--engine")
                i = next
                engine = when (v.lowercase(Locale.US)) {
                    "v1-chain" -> EngineMode.V1_CHAIN
                    "kotlin" -> EngineMode.KOTLIN
                    else -> throw IllegalArgumentException("Invalid --engine value: '$v'")
                }
            }
            arg == "--require-keywords" || arg.startsWith("--require-keywords=") -> {
                val (v, next) = extractOption(args, i, "--require-keywords")
                i = next
                requireKeywords = when (v.lowercase(Locale.US)) {
                    "true" -> true
                    "false" -> false
                    else -> throw IllegalArgumentException("Invalid --require-keywords value: '$v'")
                }
            }
            arg.startsWith("-") -> throw IllegalArgumentException("Unknown option: $arg")
            else -> inputs.add(Path.of(arg))
        }
        i++
    }

    if (!help && inputs.isEmpty()) {
        throw IllegalArgumentException("At least one corpus file or directory is required")
    }

    return RunnerConfig(
        inputPaths = inputs,
        threads = threads,
        warmup = warmup,
        iterations = iterations,
        engine = engine,
        requireKeywords = requireKeywords,
        help = help
    )
}

private fun collectFiles(paths: List<Path>): List<File> {
    val files = linkedSetOf<Path>()
    for (p in paths) {
        if (!Files.exists(p)) {
            throw IllegalArgumentException("Input path does not exist: $p")
        }
        if (Files.isRegularFile(p)) {
            files.add(p.toAbsolutePath().normalize())
        } else if (Files.isDirectory(p)) {
            Files.walk(p).use { stream ->
                val list = stream
                    .filter { Files.isRegularFile(it) }
                    .map { it.toAbsolutePath().normalize() }
                    .collect(Collectors.toList())
                files.addAll(list)
            }
        }
    }
    val sorted = files.sortedBy { it.toString() }.map { it.toFile() }
    if (sorted.isEmpty()) {
        throw IllegalArgumentException("No regular files found in input paths")
    }
    return sorted
}

private fun createEngineChain(mode: EngineMode, requireKeywords: Boolean): List<IScanEngine> {
    return when (mode) {
        EngineMode.KOTLIN -> {
            val kotlinMatchers = Matchers.filterIsInstance<IKotlinMatcher>()
            listOf(KotlinEngine(kotlinMatchers, requireKeywords = requireKeywords))
        }
        EngineMode.V1_CHAIN -> {
            val hyperMatchers = Matchers.filterIsInstance<IHyperMatcher>()
            val fallbackMatchers = Matchers.filter { it !is IHyperMatcher }.filterIsInstance<IKotlinMatcher>()
            val hyper = HyperScanEngine(hyperMatchers, requireKeywords = requireKeywords)
            if (fallbackMatchers.isEmpty()) {
                listOf(hyper)
            } else {
                val fallback = try {
                    KotlinEngine(fallbackMatchers, requireKeywords = requireKeywords)
                } catch (t: Throwable) {
                    hyper.close()
                    throw t
                }
                listOf(hyper, fallback)
            }
        }
    }
}

private fun readPeakRssKib(): Long? {
    val osName = System.getProperty("os.name").orEmpty().lowercase(Locale.US)
    if (!osName.contains("linux")) return null
    val statusPath = Path.of("/proc/self/status")
    if (!Files.isReadable(statusPath)) return null
    return try {
        val text = Files.readString(statusPath, StandardCharsets.UTF_8)
        for (line in text.lineSequence()) {
            if (line.startsWith("VmHWM:")) {
                val raw = line.removePrefix("VmHWM:").trim()
                    .removeSuffix("kB")
                    .trim()
                return raw.toLongOrNull()
            }
        }
        null
    } catch (_: Exception) {
        null
    }
}

private fun medianDouble(values: List<Double>): Double {
    val sorted = values.sorted()
    val mid = sorted.size / 2
    return if (sorted.size % 2 == 1) {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

private fun deleteRecursively(root: Path) {
    if (!Files.exists(root)) return
    Files.walk(root).use { stream ->
        stream.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }
}

fun main(args: Array<String>) {
    val cfg = try {
        parseArgs(args)
    } catch (e: IllegalArgumentException) {
        System.err.println("Error: ${e.message}")
        System.err.println(usageText())
        exitProcess(1)
    }

    if (cfg.help) {
        println(usageText())
        return
    }

    val files = try {
        collectFiles(cfg.inputPaths)
    } catch (e: IllegalArgumentException) {
        System.err.println("Error: ${e.message}")
        exitProcess(1)
    }

    val totalBytes = files.sumOf { it.length() }
    val selectedExtensions: List<IFileType> = listOf(TextType, XLSXType, DOCXType, ZIPType)

    val koinTempDir = Files.createTempDirectory("ads-v1-file-runner-")
    val executor = Executors.newFixedThreadPool(cfg.threads)
    val dispatcher = executor.asCoroutineDispatcher()
    val workerEngines = ArrayList<List<IScanEngine>>(cfg.threads)

    try {
        startKoin {
            modules(
                module {
                    single {
                        UserSignatureSettings.SettingsFile(
                            koinTempDir.resolve("UserSignatures.json").toString()
                        )
                    }
                    single { UserSignatureSettings() }
                    single {
                        AppSettings.AppSettingsFile(
                            koinTempDir.resolve("AppSettings.json").toString()
                        )
                    }
                    single { AppSettings() }
                    single {
                        ScanSettings.SettingsFile(
                            koinTempDir.resolve("ScanSettings.json").toString()
                        )
                    }
                    single { ScanSettings() }
                }
            )
        }

        for (w in 0 until cfg.threads) {
            workerEngines.add(createEngineChain(cfg.engine, cfg.requireKeywords))
        }

        fun runPass(): Long = runBlocking(dispatcher) {
            val nextIndex = AtomicInteger(0)
            val jobs = (0 until cfg.threads).map { workerIdx ->
                async(dispatcher) {
                    val engines = workerEngines[workerIdx]
                    var workerFindings = 0L
                    while (true) {
                        val idx = nextIndex.getAndIncrement()
                        if (idx >= files.size) break
                        val file = files[idx]
                        val fileTypes = IFileType.getFileType(file)
                            .filter { it in selectedExtensions }
                        for (ft in fileTypes) {
                            val doc = ft.scanFile(
                                file = file,
                                context = dispatcher,
                                engines = engines,
                                fastScan = false,
                                selectedExtensions = selectedExtensions
                            )
                            if (!doc.skipped()) {
                                workerFindings += doc.getDocumentFields().values.sum().toLong()
                            }
                        }
                    }
                    workerFindings
                }
            }
            jobs.awaitAll().sum()
        }

        var lastFindings = 0L
        for (w in 0 until cfg.warmup) {
            lastFindings = runPass()
        }

        val iterationMs = ArrayList<Double>(cfg.iterations)
        for (iter in 0 until cfg.iterations) {
            val t0 = System.nanoTime()
            lastFindings = runPass()
            val dtNanos = System.nanoTime() - t0
            iterationMs.add(dtNanos.toDouble() / 1_000_000.0)
        }

        val medianMs = medianDouble(iterationMs)
        val medianSecs = max(medianMs / 1000.0, 1e-9)
        val throughputMbS = (totalBytes.toDouble() / 1_000_000.0) / medianSecs
        val throughputMibS = (totalBytes.toDouble() / 1_048_576.0) / medianSecs
        val peakRssKib = readPeakRssKib()

        println("engine=${cfg.engine.cliName}")
        println("total_bytes=$totalBytes")
        println("file_count=${files.size}")
        println("threads=${cfg.threads}")
        println("warmup=${cfg.warmup}")
        println("iterations=${cfg.iterations}")
        println("iteration_ms=${iterationMs.joinToString(",") { String.format(Locale.US, "%.3f", it) }}")
        println("median_ms=${String.format(Locale.US, "%.3f", medianMs)}")
        println("throughput_mb_s=${String.format(Locale.US, "%.2f", throughputMbS)}")
        println("throughput_mib_s=${String.format(Locale.US, "%.2f", throughputMibS)}")
        println("findings=$lastFindings")
        println("peak_rss_kib=${peakRssKib ?: -1}")

        val iterJson = iterationMs.joinToString(",") { String.format(Locale.US, "%.3f", it) }
        val peakJson = peakRssKib?.toString() ?: "null"
        println(
            "JSON_RESULT:{" +
                "\"engine\":\"${cfg.engine.cliName}\"," +
                "\"total_bytes\":$totalBytes," +
                "\"file_count\":${files.size}," +
                "\"threads\":${cfg.threads}," +
                "\"warmup\":${cfg.warmup}," +
                "\"iterations\":${cfg.iterations}," +
                "\"iteration_ms\":[$iterJson]," +
                "\"median_ms\":${String.format(Locale.US, "%.3f", medianMs)}," +
                "\"throughput_mb_s\":${String.format(Locale.US, "%.2f", throughputMbS)}," +
                "\"throughput_mib_s\":${String.format(Locale.US, "%.2f", throughputMibS)}," +
                "\"findings\":$lastFindings," +
                "\"peak_rss_kib\":$peakJson" +
                "}"
        )
    } finally {
        for (chain in workerEngines) {
            for (engine in chain) {
                runCatching { engine.close() }
            }
        }
        runCatching { stopKoin() }
        runCatching { dispatcher.close() }
        runCatching { executor.shutdownNow() }
        runCatching { deleteRecursively(koinTempDir) }
    }
}
