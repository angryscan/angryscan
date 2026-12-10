package org.angryscan.bench

import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.stream.Collectors

enum class EngineSelection {
    ALL,
    KOTLIN,
    V1_CHAIN,
    HYPERSCAN
}

data class CliConfig(
    val inputPaths: List<Path>,
    val iterations: Int = 3,
    val warmup: Int = 1,
    val requireKeywords: Boolean = true,
    val engines: EngineSelection = EngineSelection.ALL,
    val help: Boolean = false
)

fun usageText(): String = """
    Usage: v1-bench-harness [options] <input-file-or-dir>...

    Options:
      --iterations=N             Number of measured iterations per file (default: 3, >= 1)
      --warmup=N                 Number of warmup iterations per file (default: 1, >= 0)
      --require-keywords=BOOL    Require keyword context in matchers: true|false (default: true)
      --engines=MODE             Engines to run: all|kotlin|v1-chain|hyperscan (default: all)
      -h, --help                 Show this help message and exit
""".trimIndent()

fun parseArgs(args: Array<String>): CliConfig {
    var iterations = 3
    var warmup = 1
    var requireKeywords = true
    var engines = EngineSelection.ALL
    var help = false
    var endOfOptions = false
    val inputPaths = mutableListOf<Path>()

    var i = 0
    while (i < args.size) {
        val arg = args[i]
        if (endOfOptions) {
            require(arg.isNotBlank()) { "Input path must not be blank" }
            inputPaths.add(Path.of(arg))
            i++
            continue
        }

        when {
            arg == "--" -> endOfOptions = true
            arg == "-h" || arg == "--help" -> help = true
            arg == "--iterations" || arg.startsWith("--iterations=") -> {
                val (value, nextIndex) = extractOptionValue(args, i, "--iterations")
                i = nextIndex
                val parsed = value.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid --iterations value: '$value'")
                require(parsed >= 1) { "--iterations must be >= 1, got $parsed" }
                iterations = parsed
            }
            arg == "--warmup" || arg.startsWith("--warmup=") -> {
                val (value, nextIndex) = extractOptionValue(args, i, "--warmup")
                i = nextIndex
                val parsed = value.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid --warmup value: '$value'")
                require(parsed >= 0) { "--warmup must be >= 0, got $parsed" }
                warmup = parsed
            }
            arg == "--require-keywords" || arg.startsWith("--require-keywords=") -> {
                val (value, nextIndex) = extractOptionValue(args, i, "--require-keywords")
                i = nextIndex
                requireKeywords = when (value.lowercase(Locale.US)) {
                    "true" -> true
                    "false" -> false
                    else -> throw IllegalArgumentException(
                        "Invalid --require-keywords value: '$value' (expected true or false)"
                    )
                }
            }
            arg == "--engines" || arg.startsWith("--engines=") -> {
                val (value, nextIndex) = extractOptionValue(args, i, "--engines")
                i = nextIndex
                engines = when (value.lowercase(Locale.US)) {
                    "all" -> EngineSelection.ALL
                    "kotlin" -> EngineSelection.KOTLIN
                    "v1-chain" -> EngineSelection.V1_CHAIN
                    "hyperscan" -> EngineSelection.HYPERSCAN
                    else -> throw IllegalArgumentException(
                        "Invalid --engines value: '$value' (expected all, kotlin, v1-chain, hyperscan)"
                    )
                }
            }
            arg.startsWith("-") -> {
                throw IllegalArgumentException("Unknown option: $arg")
            }
            else -> {
                require(arg.isNotBlank()) { "Input path must not be blank" }
                inputPaths.add(Path.of(arg))
            }
        }
        i++
    }

    if (!help && inputPaths.isEmpty()) {
        throw IllegalArgumentException("At least one input file or directory path is required")
    }

    return CliConfig(
        inputPaths = inputPaths,
        iterations = iterations,
        warmup = warmup,
        requireKeywords = requireKeywords,
        engines = engines,
        help = help
    )
}

private fun extractOptionValue(args: Array<String>, index: Int, flag: String): Pair<String, Int> {
    val current = args[index]
    val prefix = "$flag="
    if (current.startsWith(prefix)) {
        return current.substring(prefix.length) to index
    }
    if (index + 1 >= args.size) {
        throw IllegalArgumentException("Missing value for $flag")
    }
    return args[index + 1] to (index + 1)
}

fun collectInputFiles(paths: List<Path>): List<Path> {
    val collected = linkedSetOf<Path>()
    for (rawPath in paths) {
        if (!Files.exists(rawPath)) {
            throw IllegalArgumentException("Input path does not exist: $rawPath")
        }
        when {
            Files.isRegularFile(rawPath) -> {
                collected.add(rawPath.toAbsolutePath().normalize())
            }
            Files.isDirectory(rawPath) -> {
                val dirFiles = Files.walk(rawPath).use { stream ->
                    stream
                        .filter { Files.isRegularFile(it) }
                        .map { it.toAbsolutePath().normalize() }
                        .collect(Collectors.toList())
                }
                collected.addAll(dirFiles)
            }
            else -> {
                throw IllegalArgumentException(
                    "Unsupported input path (not a regular file or directory): $rawPath"
                )
            }
        }
    }
    val sorted = collected.sortedBy { it.toString() }
    if (sorted.isEmpty()) {
        throw IllegalArgumentException("No regular input files found in provided paths")
    }
    return sorted
}
