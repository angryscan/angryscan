package org.angryscan.bench

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

fun medianNanos(durationsNanos: List<Long>): Long {
    if (durationsNanos.isEmpty()) return 0L
    val sorted = durationsNanos.sorted()
    val mid = sorted.size / 2
    return if (sorted.size % 2 == 1) {
        sorted[mid]
    } else {
        val low = sorted[mid - 1]
        val high = sorted[mid]
        low + (high - low) / 2L
    }
}

fun meanNanos(durationsNanos: List<Long>): Double {
    if (durationsNanos.isEmpty()) return 0.0
    var sum = 0.0
    for (duration in durationsNanos) {
        sum += duration.toDouble()
    }
    return sum / durationsNanos.size.toDouble()
}

fun throughputMbPerSec(bytes: Long, durationNanos: Long): Double {
    val secs = maxOf(durationNanos.toDouble() / 1_000_000_000.0, 1e-9)
    return (bytes.toDouble() / 1_000_000.0) / secs
}

fun throughputMibPerSec(bytes: Long, durationNanos: Long): Double {
    val secs = maxOf(durationNanos.toDouble() / 1_000_000_000.0, 1e-9)
    return (bytes.toDouble() / 1_048_576.0) / secs
}

fun formatMillis(nanos: Double): String =
    String.format(Locale.US, "%.3f", nanos / 1_000_000.0)

fun formatThroughput(value: Double): String =
    String.format(Locale.US, "%.2f", value)

fun parseVmHwm(statusContent: String): String {
    for (line in statusContent.lineSequence()) {
        if (line.startsWith("VmHWM:")) {
            val value = line.removePrefix("VmHWM:").trim()
            if (value.isNotEmpty()) {
                return value
            }
        }
    }
    return "N/A"
}

fun readPeakRssDisplay(): String {
    val osName = System.getProperty("os.name").orEmpty().lowercase(Locale.US)
    if (!osName.contains("linux")) {
        return "N/A"
    }
    val statusPath = Path.of("/proc/self/status")
    return try {
        if (Files.isReadable(statusPath)) {
            parseVmHwm(Files.readString(statusPath, StandardCharsets.UTF_8))
        } else {
            "N/A"
        }
    } catch (_: Exception) {
        "N/A"
    }
}
