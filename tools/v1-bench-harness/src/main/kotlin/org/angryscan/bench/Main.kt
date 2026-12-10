package org.angryscan.bench

import org.angryscan.common.engine.IMatcher
import org.angryscan.common.engine.IScanEngine
import org.angryscan.common.engine.Match
import org.angryscan.common.engine.hyperscan.HyperScanEngine
import org.angryscan.common.engine.hyperscan.IHyperMatcher
import org.angryscan.common.engine.kotlin.IKotlinMatcher
import org.angryscan.common.engine.kotlin.KotlinEngine
import org.angryscan.common.extensions.Matchers
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

enum class EngineId(val outputName: String) {
    KOTLIN_ALL("kotlin_all"),
    V1_CHAIN("v1_chain"),
    HYPERSCAN_ONLY("hyperscan_only")
}

data class MatcherPartition(
    val allKotlin: List<IKotlinMatcher>,
    val hyper: List<IHyperMatcher>,
    val fallbackKotlin: List<IKotlinMatcher>
)

fun partitionMatchers(matchers: List<IMatcher> = Matchers): MatcherPartition {
    val allKotlin = matchers.filterIsInstance<IKotlinMatcher>()
    val hyper = matchers.filterIsInstance<IHyperMatcher>()
    val fallbackKotlin = matchers
        .filter { it !is IHyperMatcher }
        .filterIsInstance<IKotlinMatcher>()
    return MatcherPartition(
        allKotlin = allKotlin,
        hyper = hyper,
        fallbackKotlin = fallbackKotlin
    )
}

fun EngineSelection.toEngineIds(): List<EngineId> = when (this) {
    EngineSelection.ALL -> listOf(EngineId.KOTLIN_ALL, EngineId.V1_CHAIN, EngineId.HYPERSCAN_ONLY)
    EngineSelection.KOTLIN -> listOf(EngineId.KOTLIN_ALL)
    EngineSelection.V1_CHAIN -> listOf(EngineId.V1_CHAIN)
    EngineSelection.HYPERSCAN -> listOf(EngineId.HYPERSCAN_ONLY)
}

private interface BenchEngine : AutoCloseable {
    val id: EngineId
    val matcherCount: Int
    val hyperMatcherCount: Int?
    val fallbackMatcherCount: Int?
    fun scanCount(text: String): Long
}

private class SingleBenchEngine(
    override val id: EngineId,
    private val delegate: IScanEngine
) : BenchEngine {
    override val matcherCount: Int get() = delegate.matchers.size
    override val hyperMatcherCount: Int? get() = null
    override val fallbackMatcherCount: Int? get() = null

    override fun scanCount(text: String): Long {
        val matches = delegate.scan(text)
        consumeMatches(matches)
        return matches.size.toLong()
    }

    override fun close() {
        delegate.close()
    }
}

private class V1ChainBenchEngine(
    private val hyper: HyperScanEngine,
    private val fallbackKotlin: KotlinEngine
) : BenchEngine {
    override val id: EngineId = EngineId.V1_CHAIN
    override val matcherCount: Int get() = hyper.matchers.size + fallbackKotlin.matchers.size
    override val hyperMatcherCount: Int get() = hyper.matchers.size
    override val fallbackMatcherCount: Int get() = fallbackKotlin.matchers.size

    override fun scanCount(text: String): Long {
        val hyperMatches = hyper.scan(text)
        val fallbackMatches = fallbackKotlin.scan(text)
        consumeMatches(hyperMatches)
        consumeMatches(fallbackMatches)
        return hyperMatches.size.toLong() + fallbackMatches.size.toLong()
    }

    override fun close() {
        var firstError: Throwable? = null
        try {
            hyper.close()
        } catch (t: Throwable) {
            firstError = t
        }
        try {
            fallbackKotlin.close()
        } catch (t: Throwable) {
            if (firstError == null) {
                firstError = t
            } else {
                firstError.addSuppressed(t)
            }
        }
        if (firstError != null) {
            throw firstError
        }
    }
}

@Volatile
private var blackholeSink: Long = 0L

private fun consumeMatches(matches: List<Match>) {
    var acc = matches.size.toLong()
    for (match in matches) {
        acc = acc * 31L + match.startPosition + match.endPosition + match.value.length.toLong()
    }
    blackholeSink = acc
}

private data class LoadedInput(
    val displayPath: String,
    val text: String,
    val utf8Bytes: Long
)

private data class FileBenchResult(
    val inputBytes: Long,
    val findings: Long,
    val durationsNanos: List<Long>
)

private fun readUtf8Input(path: Path): LoadedInput {
    val rawBytes = Files.readAllBytes(path)
    val text = String(rawBytes, StandardCharsets.UTF_8)
    val utf8ByteCount = text.toByteArray(StandardCharsets.UTF_8).size.toLong()
    return LoadedInput(
        displayPath = path.toString(),
        text = text,
        utf8Bytes = utf8ByteCount
    )
}

private fun compileBenchEngine(
    engineId: EngineId,
    partition: MatcherPartition,
    requireKeywords: Boolean
): Pair<BenchEngine, Long> {
    val compileStart = System.nanoTime()
    val engine: BenchEngine = when (engineId) {
        EngineId.KOTLIN_ALL -> {
            SingleBenchEngine(
                id = EngineId.KOTLIN_ALL,
                delegate = KotlinEngine(partition.allKotlin, requireKeywords = requireKeywords)
            )
        }
        EngineId.V1_CHAIN -> {
            val hyper = HyperScanEngine(partition.hyper, requireKeywords = requireKeywords)
            val fallback = try {
                KotlinEngine(partition.fallbackKotlin, requireKeywords = requireKeywords)
            } catch (t: Throwable) {
                hyper.close()
                throw t
            }
            V1ChainBenchEngine(hyper = hyper, fallbackKotlin = fallback)
        }
        EngineId.HYPERSCAN_ONLY -> {
            SingleBenchEngine(
                id = EngineId.HYPERSCAN_ONLY,
                delegate = HyperScanEngine(partition.hyper, requireKeywords = requireKeywords)
            )
        }
    }
    val compileNanos = System.nanoTime() - compileStart
    return engine to compileNanos
}

private fun printResultBlock(
    engine: BenchEngine,
    requireKeywords: Boolean,
    inputFileLabel: String,
    inputBytes: Long,
    compileNanos: Long,
    findings: Long,
    iterations: Int,
    durationsNanos: List<Long>
) {
    val median = medianNanos(durationsNanos)
    val mean = meanNanos(durationsNanos)
    val mbPerSec = throughputMbPerSec(inputBytes, median)
    val mibPerSec = throughputMibPerSec(inputBytes, median)
    val peakRss = readPeakRssDisplay()

    println("engine=${engine.id.outputName}")
    println("matchers=${engine.matcherCount}")
    val hyperCount = engine.hyperMatcherCount
    val fallbackCount = engine.fallbackMatcherCount
    if (hyperCount != null && fallbackCount != null) {
        println("hyper_matchers=$hyperCount")
        println("fallback_matchers=$fallbackCount")
    }
    println("require_keywords=$requireKeywords")
    println("input_file=$inputFileLabel")
    println("input_bytes=$inputBytes")
    println("compile_ms=${formatMillis(compileNanos.toDouble())}")
    println("findings=$findings")
    println("iterations=$iterations")
    println("median_ms=${formatMillis(median.toDouble())}")
    println("mean_ms=${formatMillis(mean)}")
    println("throughput_mb_s=${formatThroughput(mbPerSec)} MB/s")
    println("throughput_mib_s=${formatThroughput(mibPerSec)} MiB/s")
    println("peak_rss=$peakRss")
}

private fun runEngineSuite(
    engineId: EngineId,
    partition: MatcherPartition,
    inputFiles: List<Path>,
    config: CliConfig,
    needsLeadingSeparator: Boolean
) {
    val (engine, compileNanos) = compileBenchEngine(
        engineId = engineId,
        partition = partition,
        requireKeywords = config.requireKeywords
    )

    engine.use { activeEngine ->
        val fileResults = ArrayList<FileBenchResult>(inputFiles.size)
        var printedAny = needsLeadingSeparator

        for (filePath in inputFiles) {
            val input = readUtf8Input(filePath)
            var findings = 0L

            for (w in 0 until config.warmup) {
                findings = activeEngine.scanCount(input.text)
            }

            val durations = ArrayList<Long>(config.iterations)
            for (iter in 0 until config.iterations) {
                val start = System.nanoTime()
                val count = activeEngine.scanCount(input.text)
                val elapsed = System.nanoTime() - start
                durations.add(elapsed)
                if (iter == 0 && config.warmup == 0) {
                    findings = count
                }
            }

            if (printedAny) {
                println()
            }
            printResultBlock(
                engine = activeEngine,
                requireKeywords = config.requireKeywords,
                inputFileLabel = input.displayPath,
                inputBytes = input.utf8Bytes,
                compileNanos = compileNanos,
                findings = findings,
                iterations = config.iterations,
                durationsNanos = durations
            )
            printedAny = true

            fileResults.add(
                FileBenchResult(
                    inputBytes = input.utf8Bytes,
                    findings = findings,
                    durationsNanos = durations
                )
            )
        }

        if (fileResults.size > 1) {
            val totalBytes = fileResults.sumOf { it.inputBytes }
            val totalFindings = fileResults.sumOf { it.findings }
            val totalIterDurations = (0 until config.iterations).map { iter ->
                fileResults.sumOf { it.durationsNanos[iter] }
            }
            println()
            printResultBlock(
                engine = activeEngine,
                requireKeywords = config.requireKeywords,
                inputFileLabel = "ALL (${fileResults.size} files)",
                inputBytes = totalBytes,
                compileNanos = compileNanos,
                findings = totalFindings,
                iterations = config.iterations,
                durationsNanos = totalIterDurations
            )
        }
    }
}

fun main(args: Array<String>) {
    val config = try {
        parseArgs(args)
    } catch (e: IllegalArgumentException) {
        System.err.println("Error: ${e.message}")
        System.err.println()
        System.err.println(usageText())
        exitProcess(1)
    }

    if (config.help) {
        println(usageText())
        return
    }

    val inputFiles = try {
        collectInputFiles(config.inputPaths)
    } catch (e: IllegalArgumentException) {
        System.err.println("Error: ${e.message}")
        exitProcess(1)
    }

    val partition = partitionMatchers(Matchers)
    val selectedEngines = config.engines.toEngineIds()

    for ((index, engineId) in selectedEngines.withIndex()) {
        runEngineSuite(
            engineId = engineId,
            partition = partition,
            inputFiles = inputFiles,
            config = config,
            needsLeadingSeparator = index > 0
        )
    }
}
