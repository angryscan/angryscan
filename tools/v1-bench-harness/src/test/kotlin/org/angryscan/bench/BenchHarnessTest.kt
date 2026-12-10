package org.angryscan.bench

import org.angryscan.common.extensions.Matchers
import org.angryscan.common.matchers.CryptoSeedPhrase
import java.nio.file.Files
import java.nio.file.Path
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BenchHarnessTest {

    @Test
    fun parseArgsUsesExpectedDefaults() {
        val config = parseArgs(arrayOf("/tmp/sample.txt"))
        assertEquals(listOf(Path.of("/tmp/sample.txt")), config.inputPaths)
        assertEquals(3, config.iterations)
        assertEquals(1, config.warmup)
        assertTrue(config.requireKeywords)
        assertEquals(EngineSelection.ALL, config.engines)
        assertFalse(config.help)
    }

    @Test
    fun parseArgsParsesAllFlagsAndMultiplePaths() {
        val config = parseArgs(
            arrayOf(
                "--iterations=5",
                "--warmup=0",
                "--require-keywords=false",
                "--engines=v1-chain",
                "a.txt",
                "b.txt"
            )
        )
        assertEquals(listOf(Path.of("a.txt"), Path.of("b.txt")), config.inputPaths)
        assertEquals(5, config.iterations)
        assertEquals(0, config.warmup)
        assertFalse(config.requireKeywords)
        assertEquals(EngineSelection.V1_CHAIN, config.engines)
        assertFalse(config.help)
    }

    @Test
    fun parseArgsSupportsSpaceSeparatedFlagsAndHelp() {
        val helpConfig = parseArgs(arrayOf("--help"))
        assertTrue(helpConfig.help)

        val shortHelpConfig = parseArgs(arrayOf("-h"))
        assertTrue(shortHelpConfig.help)

        val spaceConfig = parseArgs(
            arrayOf(
                "--iterations", "4",
                "--warmup", "2",
                "--require-keywords", "true",
                "--engines", "hyperscan",
                "input.txt"
            )
        )
        assertEquals(4, spaceConfig.iterations)
        assertEquals(2, spaceConfig.warmup)
        assertTrue(spaceConfig.requireKeywords)
        assertEquals(EngineSelection.HYPERSCAN, spaceConfig.engines)
    }

    @Test
    fun parseArgsRejectsInvalidInputsAndOptions() {
        assertFailsWith<IllegalArgumentException> { parseArgs(emptyArray()) }
        assertFailsWith<IllegalArgumentException> { parseArgs(arrayOf("--iterations=0", "a.txt")) }
        assertFailsWith<IllegalArgumentException> { parseArgs(arrayOf("--warmup=-1", "a.txt")) }
        assertFailsWith<IllegalArgumentException> { parseArgs(arrayOf("--require-keywords=maybe", "a.txt")) }
        assertFailsWith<IllegalArgumentException> { parseArgs(arrayOf("--engines=rust", "a.txt")) }
        assertFailsWith<IllegalArgumentException> { parseArgs(arrayOf("--unknown-flag", "a.txt")) }
    }

    @Test
    fun calculatesMedianMeanAndThroughput() {
        assertEquals(0L, medianNanos(emptyList()))
        assertEquals(42L, medianNanos(listOf(42L)))
        assertEquals(20L, medianNanos(listOf(30L, 10L, 20L)))
        assertEquals(25L, medianNanos(listOf(40L, 10L, 30L, 20L)))

        assertEquals(0.0, meanNanos(emptyList()))
        assertTrue(abs(meanNanos(listOf(10L, 20L, 30L)) - 20.0) < 1e-9)

        // 10_000_000 bytes in 2 seconds -> 5.0 MB/s
        val mbPerSec = throughputMbPerSec(bytes = 10_000_000L, durationNanos = 2_000_000_000L)
        assertTrue(abs(mbPerSec - 5.0) < 1e-9)

        // 10 MiB (10 * 1_048_576 bytes) in 2 seconds -> 5.0 MiB/s
        val mibPerSec = throughputMibPerSec(bytes = 10L * 1_048_576L, durationNanos = 2_000_000_000L)
        assertTrue(abs(mibPerSec - 5.0) < 1e-9)

        // Floor at 1e-9s prevents division by zero
        assertTrue(throughputMbPerSec(bytes = 100L, durationNanos = 0L).isFinite())
        assertTrue(throughputMibPerSec(bytes = 100L, durationNanos = 0L).isFinite())
    }

    @Test
    fun parsesVmHwmFromProcStatus() {
        val statusWithVmHwm = """
            Name:   java
            VmPeak:   512000 kB
            VmSize:   480000 kB
            VmHWM:    245760 kB
            VmRSS:    200000 kB
        """.trimIndent()
        assertEquals("245760 kB", parseVmHwm(statusWithVmHwm))

        val statusWithoutVmHwm = """
            Name:   java
            VmRSS:    200000 kB
        """.trimIndent()
        assertEquals("N/A", parseVmHwm(statusWithoutVmHwm))
    }

    @Test
    fun partitionsCoreMatchersInto65Kotlin64HyperAnd1Fallback() {
        val partition = partitionMatchers(Matchers)
        assertEquals(65, Matchers.size)
        assertEquals(65, partition.allKotlin.size)
        assertEquals(64, partition.hyper.size)
        assertEquals(1, partition.fallbackKotlin.size)
        assertEquals(CryptoSeedPhrase.name, partition.fallbackKotlin.single().name)
        assertTrue(partition.fallbackKotlin.single() === CryptoSeedPhrase)
    }

    @Test
    fun collectInputFilesExpandsDirectoriesDeterministically() {
        val tempDir = Files.createTempDirectory("v1-bench-test")
        try {
            val subDir = Files.createDirectory(tempDir.resolve("nested"))
            val fileB = Files.writeString(tempDir.resolve("b.txt"), "b")
            val fileA = Files.writeString(subDir.resolve("a.txt"), "a")

            val files = collectInputFiles(listOf(tempDir))
            assertEquals(
                listOf(fileB.toAbsolutePath().normalize(), fileA.toAbsolutePath().normalize())
                    .sortedBy { it.toString() },
                files
            )

            assertFailsWith<IllegalArgumentException> {
                collectInputFiles(listOf(tempDir.resolve("missing.txt")))
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
