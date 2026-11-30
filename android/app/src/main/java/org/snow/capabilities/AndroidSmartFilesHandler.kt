package org.snow.capabilities

import android.content.Context
import android.webkit.MimeTypeMap
import org.snow.security.SafeLog
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Standalone SAF-sandboxed Smart Files engine for Android (`snow_smart_files`).
 *
 * Operates strictly within the owner-selected SAF Transfer Folder via [AndroidFileHandler.SafNode],
 * enforcing Zip-Slip traversal checks, Unix symlink rejection, 500-entry limits, and
 * 250 MiB uncompressed caps while never silently overwriting or arbitrarily deleting files.
 */
class AndroidSmartFilesHandler(
    private val context: Context,
    private val fileHandler: AndroidFileHandler
) {
    companion object {
        private const val TAG = "AndroidSmartFiles"
        const val MAX_ZIP_ENTRIES = 500
        const val MAX_UNZIP_BYTES = 250L * 1024L * 1024L
        const val MAX_HASH_FILE_BYTES = 32L * 1024L * 1024L
        const val MAX_SCAN_FILES = 2000

        private val EXT_TO_CATEGORY = mapOf(
            "jpg" to "Images", "jpeg" to "Images", "png" to "Images", "gif" to "Images",
            "webp" to "Images", "bmp" to "Images", "heic" to "Images", "svg" to "Images",
            "pdf" to "Documents", "doc" to "Documents", "docx" to "Documents", "txt" to "Documents",
            "md" to "Documents", "csv" to "Documents", "xlsx" to "Documents", "xls" to "Documents",
            "pptx" to "Documents", "ppt" to "Documents", "odt" to "Documents", "rtf" to "Documents",
            "mp3" to "Audio", "wav" to "Audio", "flac" to "Audio", "aac" to "Audio",
            "ogg" to "Audio", "m4a" to "Audio", "opus" to "Audio",
            "mp4" to "Video", "mkv" to "Video", "mov" to "Video", "avi" to "Video",
            "webm" to "Video", "3gp" to "Video",
            "zip" to "Archives", "tar" to "Archives", "gz" to "Archives", "7z" to "Archives",
            "rar" to "Archives", "bz2" to "Archives", "xz" to "Archives",
            "py" to "Code", "kt" to "Code", "java" to "Code", "js" to "Code",
            "ts" to "Code", "json" to "Code", "xml" to "Code", "yaml" to "Code",
            "yml" to "Code", "html" to "Code", "css" to "Code", "sh" to "Code", "ps1" to "Code"
        )

        private val COMMON_MIME = mapOf(
            "txt" to "text/plain",
            "md" to "text/markdown",
            "json" to "application/json",
            "xml" to "application/xml",
            "csv" to "text/csv",
            "html" to "text/html",
            "pdf" to "application/pdf",
            "png" to "image/png",
            "jpg" to "image/jpeg",
            "jpeg" to "image/jpeg",
            "webp" to "image/webp",
            "mp3" to "audio/mpeg",
            "mp4" to "video/mp4",
            "zip" to "application/zip"
        )
    }

    fun handleSmartFiles(subAction: String, data: Map<String, Any?>?): Map<String, Any?> {
        return when (subAction.trim().lowercase(Locale.ROOT)) {
            "metadata" -> inspectMetadata(data)
            "find_duplicates" -> findDuplicates(data)
            "organize_preview" -> organizeDirectory(data, apply = false)
            "organize_apply" -> organizeDirectory(data, apply = true)
            "zip" -> zipPaths(data)
            "unzip" -> unzipArchive(data)
            else -> mapOf(
                "status" to "INVALID_ARGUMENT",
                "success" to false,
                "error" to "Unsupported local smart_files action '$subAction'."
            )
        }
    }

    private fun inspectMetadata(data: Map<String, Any?>?): Map<String, Any?> {
        val rawPath = ((data?.get("path") as? String) ?: (data?.get("root_path") as? String))?.trim().orEmpty()
        val (segments, pathErr) = fileHandler.validateRelativeSafSegments(rawPath, allowEmpty = true)
        if (pathErr != null || segments == null) {
            return pathErr ?: mapOf("status" to "INVALID_PATH", "error" to "Invalid relative SAF path.")
        }
        val (root, safErr) = fileHandler.resolveSafRootForM44(requireWrite = false)
        if (safErr != null || root == null) {
            return safErr ?: mapOf("status" to "SAF_FOLDER_NOT_CONFIGURED", "error" to "Transfer Folder not configured.")
        }
        val target = resolveNode(root, segments)
            ?: return mapOf("status" to "FILE_NOT_FOUND", "error" to "Path '${segments.joinToString("/")}' not found in Transfer Folder.")

        val ext = (target.name ?: "").substringAfterLast('.', "").lowercase(Locale.ROOT)
        val sha = if (target.isFile && target.length <= MAX_HASH_FILE_BYTES) {
            computeSha256(target)
        } else {
            null
        }
        return linkedMapOf<String, Any?>(
            "status" to "success",
            "success" to true,
            "action" to "metadata",
            "path" to segments.joinToString("/"),
            "name" to (target.name ?: "root"),
            "type" to if (target.isDirectory) "directory" else "file",
            "size_bytes" to if (target.isDirectory) 0L else target.length,
            "last_modified" to target.lastModified,
            "extension" to ext,
            "mime_type" to if (target.isDirectory) "inode/directory" else guessMime(target.name ?: ""),
            "sha256" to sha,
            "child_count" to if (target.isDirectory) target.listChildren().size else null,
            "storage_mode" to "saf_tree"
        )
    }

    private fun findDuplicates(data: Map<String, Any?>?): Map<String, Any?> {
        val rawRoot = ((data?.get("root_path") as? String) ?: (data?.get("path") as? String))?.trim().orEmpty()
        val (segments, pathErr) = fileHandler.validateRelativeSafSegments(rawRoot, allowEmpty = true)
        if (pathErr != null || segments == null) {
            return pathErr ?: mapOf("status" to "INVALID_PATH", "error" to "Invalid SAF directory path.")
        }
        val minSize = ((data?.get("min_size_bytes") as? Number)?.toLong() ?: 1L).coerceAtLeast(0L)
        val maxFiles = ((data?.get("max_files") as? Number)?.toInt() ?: 1000).coerceIn(1, MAX_SCAN_FILES)
        val maxDepth = ((data?.get("max_depth") as? Number)?.toInt() ?: 5).coerceIn(1, 8)

        val (root, safErr) = fileHandler.resolveSafRootForM44(requireWrite = false)
        if (safErr != null || root == null) {
            return safErr ?: mapOf("status" to "SAF_FOLDER_NOT_CONFIGURED", "error" to "Transfer Folder not configured.")
        }
        val startDir = resolveNode(root, segments)
        if (startDir == null || !startDir.isDirectory) {
            return mapOf("status" to "NOT_FOUND", "error" to "Directory '${segments.joinToString("/")}' not found in Transfer Folder.")
        }

        val queue = ArrayDeque<Triple<AndroidFileHandler.SafNode, String, Int>>()
        queue.addLast(Triple(startDir, segments.joinToString("/"), 0))

        data class FileEntry(val relPath: String, val node: AndroidFileHandler.SafNode, val size: Long)
        val bySize = linkedMapOf<Long, MutableList<FileEntry>>()
        var scannedFiles = 0
        var truncated = false
        var skippedLarge = 0

        while (queue.isNotEmpty() && scannedFiles < maxFiles) {
            val (dir, prefix, depth) = queue.removeFirst()
            for (child in dir.listChildren()) {
                val name = child.name ?: continue
                val rel = if (prefix.isEmpty()) name else "$prefix/$name"
                if (child.isDirectory) {
                    if (depth + 1 < maxDepth) {
                        queue.addLast(Triple(child, rel, depth + 1))
                    }
                } else if (child.isFile) {
                    if (scannedFiles >= maxFiles) {
                        truncated = true
                        break
                    }
                    scannedFiles++
                    val sz = child.length
                    if (sz >= minSize) {
                        if (sz > MAX_HASH_FILE_BYTES) {
                            skippedLarge++
                        } else {
                            bySize.getOrPut(sz) { mutableListOf() }.add(FileEntry(rel, child, sz))
                        }
                    }
                }
            }
        }

        val groups = mutableListOf<Map<String, Any?>>()
        var wastedBytes = 0L
        for ((sz, entries) in bySize) {
            if (entries.size < 2) continue
            val byHash = linkedMapOf<String, MutableList<FileEntry>>()
            for (e in entries) {
                val hash = computeSha256(e.node) ?: continue
                byHash.getOrPut(hash) { mutableListOf() }.add(e)
            }
            for ((hash, matches) in byHash) {
                if (matches.size < 2) continue
                wastedBytes += sz * (matches.size - 1)
                groups.add(
                    mapOf(
                        "sha256" to hash,
                        "size_bytes" to sz,
                        "count" to matches.size,
                        "paths" to matches.map { it.relPath }
                    )
                )
            }
        }

        return mapOf(
            "status" to "success",
            "success" to true,
            "action" to "find_duplicates",
            "duplicate_groups" to groups,
            "duplicate_group_count" to groups.size,
            "wasted_bytes" to wastedBytes,
            "scanned_files" to scannedFiles,
            "skipped_large_files" to skippedLarge,
            "truncated" to truncated,
            "storage_mode" to "saf_tree"
        )
    }

    private fun organizeDirectory(data: Map<String, Any?>?, apply: Boolean): Map<String, Any?> {
        val rawRoot = ((data?.get("root_path") as? String) ?: (data?.get("path") as? String))?.trim().orEmpty()
        val (segments, pathErr) = fileHandler.validateRelativeSafSegments(rawRoot, allowEmpty = true)
        if (pathErr != null || segments == null) {
            return pathErr ?: mapOf("status" to "INVALID_PATH", "error" to "Invalid SAF directory path.")
        }
        val strategy = ((data?.get("strategy") as? String) ?: "by_type").trim().lowercase(Locale.ROOT)
        if (strategy !in setOf("by_type", "by_extension", "by_date")) {
            return mapOf("status" to "INVALID_ARGUMENT", "error" to "strategy must be by_type, by_extension, or by_date.")
        }

        val (root, safErr) = fileHandler.resolveSafRootForM44(requireWrite = apply)
        if (safErr != null || root == null) {
            return safErr ?: mapOf("status" to "SAF_FOLDER_NOT_CONFIGURED", "error" to "Transfer Folder not configured.")
        }
        val dir = resolveNode(root, segments)
        if (dir == null || !dir.isDirectory) {
            return mapOf("status" to "NOT_FOUND", "error" to "Directory '${segments.joinToString("/")}' not found in Transfer Folder.")
        }

        val prefix = segments.joinToString("/")
        val dateFmt = SimpleDateFormat("yyyy-MM", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val planned = mutableListOf<Map<String, Any?>>()
        val skippedConflicts = mutableListOf<Map<String, Any?>>()
        val moved = mutableListOf<Map<String, Any?>>()

        val directChildren = dir.listChildren().filter { it.exists && it.isFile }
        for (child in directChildren) {
            val fileName = child.name ?: continue
            val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
            val bucket = when (strategy) {
                "by_type" -> EXT_TO_CATEGORY[ext] ?: "Other"
                "by_extension" -> if (ext.isNotEmpty()) ext.uppercase(Locale.ROOT) else "NO_EXT"
                "by_date" -> if (child.lastModified > 0L) dateFmt.format(Date(child.lastModified)) else "unknown"
                else -> "Other"
            }
            val srcRel = if (prefix.isEmpty()) fileName else "$prefix/$fileName"
            val dstRel = if (prefix.isEmpty()) "$bucket/$fileName" else "$prefix/$bucket/$fileName"
            val existingBucket = dir.findChild(bucket)
            val collision = existingBucket?.findChild(fileName) != null

            planned.add(
                mapOf(
                    "source_path" to srcRel,
                    "dest_folder" to bucket,
                    "dest_path" to dstRel,
                    "size_bytes" to child.length,
                    "conflict" to collision
                )
            )
            if (collision) {
                skippedConflicts.add(mapOf("source_path" to srcRel, "dest_path" to dstRel, "reason" to "destination_exists"))
                continue
            }
            if (!apply) continue

            val bucketDir = when {
                existingBucket == null -> dir.createChildDirectory(bucket)
                existingBucket.isDirectory -> existingBucket
                else -> null
            }
            if (bucketDir == null) {
                skippedConflicts.add(mapOf("source_path" to srcRel, "dest_path" to dstRel, "reason" to "bucket_unavailable"))
                continue
            }
            if (bucketDir.findChild(fileName) != null) {
                skippedConflicts.add(mapOf("source_path" to srcRel, "dest_path" to dstRel, "reason" to "destination_exists"))
                continue
            }
            val newDoc = bucketDir.createChildFile(guessMime(fileName), fileName)
            if (newDoc == null) {
                skippedConflicts.add(mapOf("source_path" to srcRel, "dest_path" to dstRel, "reason" to "create_failed"))
                continue
            }
            val copiedBytes = copySafStream(child, newDoc)
            if (copiedBytes == null || copiedBytes != child.length || !newDoc.exists) {
                try { newDoc.delete() } catch (_: Exception) {}
                skippedConflicts.add(mapOf("source_path" to srcRel, "dest_path" to dstRel, "reason" to "copy_verification_failed"))
                continue
            }
            val deletedOrig = try { child.delete() } catch (_: Exception) { false }
            moved.add(
                mapOf(
                    "source_path" to srcRel,
                    "dest_path" to dstRel,
                    "size_bytes" to copiedBytes,
                    "source_removed" to deletedOrig
                )
            )
        }

        return if (!apply) {
            mapOf(
                "status" to "success",
                "success" to true,
                "action" to "organize_preview",
                "strategy" to strategy,
                "planned_moves" to planned,
                "planned_count" to planned.size,
                "conflict_count" to skippedConflicts.size,
                "storage_mode" to "saf_tree"
            )
        } else {
            mapOf(
                "status" to "success",
                "success" to true,
                "action" to "organize_apply",
                "strategy" to strategy,
                "moved" to moved,
                "moved_count" to moved.size,
                "skipped_conflicts" to skippedConflicts,
                "conflict_count" to skippedConflicts.size,
                "storage_mode" to "saf_tree"
            )
        }
    }

    private fun zipPaths(data: Map<String, Any?>?): Map<String, Any?> {
        val rawArchive = ((data?.get("archive_path") as? String) ?: "").trim()
        val (archSegs, archErr) = fileHandler.validateRelativeSafSegments(rawArchive, allowEmpty = false)
        if (archErr != null || archSegs == null || archSegs.isEmpty()) {
            return archErr ?: mapOf("status" to "INVALID_PATH", "error" to "'archive_path' must be a valid relative SAF path.")
        }

        val rawSources = mutableListOf<String>()
        val srcList = data?.get("source_paths") as? List<*>
        srcList?.forEach { item ->
            val s = item?.toString()?.trim()
            if (!s.isNullOrEmpty()) rawSources.add(s)
        }
        if (rawSources.isEmpty()) {
            val single = ((data?.get("path") as? String) ?: (data?.get("root_path") as? String))?.trim()
            if (!single.isNullOrEmpty()) rawSources.add(single)
        }
        if (rawSources.isEmpty()) {
            return mapOf("status" to "INVALID_ARGUMENT", "error" to "At least one relative SAF path is required in 'source_paths'.")
        }

        val (root, safErr) = fileHandler.resolveSafRootForM44(requireWrite = true)
        if (safErr != null || root == null) {
            return safErr ?: mapOf("status" to "SAF_FOLDER_NOT_CONFIGURED", "error" to "Transfer Folder not configured.")
        }

        val parsedSources = mutableListOf<Pair<List<String>, AndroidFileHandler.SafNode>>()
        for (rawSrc in rawSources) {
            val (segs, err) = fileHandler.validateRelativeSafSegments(rawSrc, allowEmpty = false)
            if (err != null || segs == null) {
                return err ?: mapOf("status" to "INVALID_PATH", "error" to "Invalid source path '$rawSrc'.")
            }
            val node = resolveNode(root, segs)
                ?: return mapOf("status" to "FILE_NOT_FOUND", "error" to "Source path '${segs.joinToString("/")}' not found in Transfer Folder.")
            parsedSources.add(segs to node)
        }

        val archParent = ensureParentDirs(root, archSegs.dropLast(1))
            ?: return mapOf("status" to "WRITE_FAILED", "error" to "Failed preparing parent directories for archive.")
        val archFileName = archSegs.last()
        if (archParent.findChild(archFileName) != null) {
            return mapOf("status" to "FILE_EXISTS", "error" to "Archive '$rawArchive' already exists; SNOW refuses to overwrite existing archives.")
        }

        data class ZipSourceItem(val entryPath: String, val node: AndroidFileHandler.SafNode)
        val entriesToPack = mutableListOf<ZipSourceItem>()
        var totalSourceBytes = 0L

        fun collect(node: AndroidFileHandler.SafNode, zipPrefix: String): Map<String, Any?>? {
            if (node.isFile) {
                if (entriesToPack.size >= MAX_ZIP_ENTRIES) {
                    return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to "Archive exceeds $MAX_ZIP_ENTRIES entries limit.")
                }
                totalSourceBytes += node.length
                if (totalSourceBytes > MAX_UNZIP_BYTES) {
                    return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to "Total source bytes exceed 250 MiB cap.")
                }
                entriesToPack.add(ZipSourceItem(zipPrefix, node))
            } else if (node.isDirectory) {
                for (child in node.listChildren()) {
                    val cname = child.name ?: continue
                    val nextPrefix = "$zipPrefix/$cname"
                    collect(child, nextPrefix)?.let { return it }
                }
            }
            return null
        }

        for ((segs, node) in parsedSources) {
            collect(node, segs.last())?.let { return it }
        }
        if (entriesToPack.isEmpty()) {
            return mapOf("status" to "EMPTY_ARCHIVE", "error" to "No files found under specified source_paths.")
        }

        val archDoc = archParent.createChildFile("application/zip", archFileName)
            ?: return mapOf("status" to "WRITE_FAILED", "error" to "Failed creating archive file '$archFileName'.")
        val outStream = archDoc.openOutputStream(true)
            ?: return mapOf("status" to "WRITE_FAILED", "error" to "Failed opening output stream for '$archFileName'.")

        return try {
            ZipOutputStream(outStream).use { zos ->
                val buf = ByteArray(8192)
                for (item in entriesToPack) {
                    zos.putNextEntry(ZipEntry(item.entryPath))
                    val ins = item.node.openInputStream()
                        ?: throw IllegalStateException("Cannot read source '${item.entryPath}'.")
                    ins.use { src ->
                        while (true) {
                            val r = src.read(buf)
                            if (r <= 0) break
                            zos.write(buf, 0, r)
                        }
                    }
                    zos.closeEntry()
                }
                zos.finish()
            }
            mapOf(
                "status" to "success",
                "success" to true,
                "action" to "zip",
                "archive_path" to archSegs.joinToString("/"),
                "entry_count" to entriesToPack.size,
                "total_uncompressed_bytes" to totalSourceBytes,
                "archive_bytes" to archDoc.length,
                "storage_mode" to "saf_tree"
            )
        } catch (e: Exception) {
            try { archDoc.delete() } catch (_: Exception) {}
            mapOf("status" to "WRITE_FAILED", "error" to "Failed writing archive: ${e.message}")
        }
    }

    private fun unzipArchive(data: Map<String, Any?>?): Map<String, Any?> {
        val rawArchive = ((data?.get("archive_path") as? String) ?: (data?.get("path") as? String) ?: "").trim()
        val (archSegs, archErr) = fileHandler.validateRelativeSafSegments(rawArchive, allowEmpty = false)
        if (archErr != null || archSegs == null || archSegs.isEmpty()) {
            return archErr ?: mapOf("status" to "INVALID_PATH", "error" to "'archive_path' must be a valid relative SAF path.")
        }
        val rawDest = (data?.get("dest_dir") as? String)?.trim().orEmpty()
        val (destSegs, destErr) = fileHandler.validateRelativeSafSegments(rawDest, allowEmpty = true)
        if (destErr != null || destSegs == null) {
            return destErr ?: mapOf("status" to "INVALID_PATH", "error" to "Invalid dest_dir path.")
        }

        val (root, safErr) = fileHandler.resolveSafRootForM44(requireWrite = true)
        if (safErr != null || root == null) {
            return safErr ?: mapOf("status" to "SAF_FOLDER_NOT_CONFIGURED", "error" to "Transfer Folder not configured.")
        }
        val archNode = resolveNode(root, archSegs)
        if (archNode == null || !archNode.exists || !archNode.isFile) {
            return mapOf("status" to "FILE_NOT_FOUND", "error" to "Archive '${archSegs.joinToString("/")}' not found in Transfer Folder.")
        }
        if (archNode.length > MAX_UNZIP_BYTES) {
            return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to "Archive exceeds maximum 250 MiB limit.")
        }

        val existingDest = if (destSegs.isEmpty()) root else resolveNode(root, destSegs)
        if (existingDest != null && !existingDest.isDirectory) {
            return mapOf("status" to "WRITE_FAILED", "error" to "Destination '${destSegs.joinToString("/")}' is not a directory.")
        }

        val tempDir = context.cacheDir?.takeIf { it.exists() || it.mkdirs() }
            ?: File(System.getProperty("java.io.tmpdir"))
        val tempZip = File.createTempFile("snow_unzip_", ".zip", tempDir)
        try {
            val ins = archNode.openInputStream()
                ?: return mapOf("status" to "READ_FAILED", "error" to "Unable to open archive stream.")
            var copiedArchiveBytes = 0L
            ins.use { src ->
                FileOutputStream(tempZip).use { dst ->
                    val buf = ByteArray(8192)
                    while (true) {
                        val r = src.read(buf)
                        if (r <= 0) break
                        copiedArchiveBytes += r
                        if (copiedArchiveBytes > MAX_UNZIP_BYTES) {
                            return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to "Archive stream exceeds 250 MiB limit.")
                        }
                        dst.write(buf, 0, r)
                    }
                }
            }

            // 1. Inspect central directory for encrypted entries & Unix symlink entries BEFORE creating any SAF files
            inspectZipCentralDirectory(tempZip)?.let { (errStatus, entryName) ->
                return if (errStatus == "ENCRYPTED_ARCHIVE_UNSUPPORTED") {
                    mapOf(
                        "status" to "ENCRYPTED_ARCHIVE_UNSUPPORTED",
                        "error" to "ZIP entry '$entryName' is encrypted; encrypted archives are unsupported."
                    )
                } else {
                    mapOf(
                        "status" to "SYMLINK_FORBIDDEN",
                        "error" to "ZIP entry '$entryName' is a symbolic link, which is blocked for security."
                    )
                }
            }

            // 2. Validate every entry (Zip-Slip, 500-entry limit, declared sizes, target collision) BEFORE creating files
            val seenPaths = mutableSetOf<String>()
            var entryCount = 0
            ZipInputStream(FileInputStream(tempZip)).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    entryCount++
                    if (entryCount > MAX_ZIP_ENTRIES) {
                        return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to "Archive exceeds $MAX_ZIP_ENTRIES entries limit.")
                    }
                    val entrySegs = validateZipEntrySegments(entry.name)
                        ?: return mapOf(
                            "status" to "ZIP_SLIP_DETECTED",
                            "error" to "Blocked unsafe ZIP entry path '${entry.name}'."
                        )
                    if (!entry.isDirectory) {
                        val existing = if (existingDest != null) resolveNode(existingDest, entrySegs) else null
                        if (existing != null) {
                            return mapOf(
                                "status" to "FILE_EXISTS",
                                "error" to "Target '${entrySegs.joinToString("/")}' already exists; unzip refuses to overwrite existing files."
                            )
                        }
                        val normalizedKey = entrySegs.joinToString("/")
                        if (!seenPaths.add(normalizedKey)) {
                            return mapOf(
                                "status" to "FILE_EXISTS",
                                "error" to "Duplicate ZIP entry '$normalizedKey' is rejected."
                            )
                        }
                    }
                    zis.closeEntry()
                }
            }

            // 3. Create destination root and extract files with streaming 250 MiB uncompressed guard and cleanup on abort
            val destRoot = ensureParentDirs(root, destSegs)
                ?: return mapOf("status" to "WRITE_FAILED", "error" to "Failed preparing destination directory.")
            val createdNodes = mutableListOf<AndroidFileHandler.SafNode>()
            val extractedPaths = mutableListOf<String>()
            var totalUncompressed = 0L
            try {
                ZipInputStream(FileInputStream(tempZip)).use { zis ->
                    val buf = ByteArray(8192)
                    while (true) {
                        val entry = zis.nextEntry ?: break
                        val segs = validateZipEntrySegments(entry.name) ?: continue
                        if (entry.isDirectory) {
                            ensureParentDirs(destRoot, segs)
                        } else if (segs.isNotEmpty()) {
                            val parent = ensureParentDirs(destRoot, segs.dropLast(1))
                                ?: throw IllegalStateException("Cannot create destination directory for '${entry.name}'.")
                            val fileName = segs.last()
                            val outDoc = parent.createChildFile(guessMime(fileName), fileName)
                                ?: throw IllegalStateException("Cannot create destination file '$fileName'.")
                            createdNodes.add(outDoc)
                            val outStream = outDoc.openOutputStream(true)
                                ?: throw IllegalStateException("Cannot write destination file '$fileName'.")
                            outStream.use { out ->
                                while (true) {
                                    val r = zis.read(buf)
                                    if (r <= 0) break
                                    totalUncompressed += r
                                    if (totalUncompressed > MAX_UNZIP_BYTES) {
                                        throw ZipBombException("Archive uncompressed content exceeds 250 MiB limit.")
                                    }
                                    out.write(buf, 0, r)
                                }
                            }
                            val prefix = destSegs.joinToString("/")
                            extractedPaths.add(if (prefix.isEmpty()) segs.joinToString("/") else "$prefix/${segs.joinToString("/")}")
                        }
                        zis.closeEntry()
                    }
                }
            } catch (e: ZipBombException) {
                createdNodes.reversed().forEach { try { it.delete() } catch (_: Exception) {} }
                return mapOf("status" to "ZIP_LIMIT_EXCEEDED", "error" to (e.message ?: "Uncompressed ZIP size limit exceeded."))
            } catch (e: Exception) {
                createdNodes.reversed().forEach { try { it.delete() } catch (_: Exception) {} }
                return mapOf("status" to "UNZIP_FAILED", "error" to "Archive extraction failed: ${e.message}")
            }

            SafeLog.i(TAG, "Extracted ${extractedPaths.size} SAF entries ($totalUncompressed bytes) from ${archSegs.joinToString("/")}")
            return mapOf(
                "status" to "success",
                "success" to true,
                "action" to "unzip",
                "archive_path" to archSegs.joinToString("/"),
                "dest_dir" to destSegs.joinToString("/"),
                "extracted_count" to extractedPaths.size,
                "extracted_paths" to extractedPaths,
                "total_uncompressed_bytes" to totalUncompressed,
                "storage_mode" to "saf_tree"
            )
        } finally {
            try { tempZip.delete() } catch (_: Exception) {}
        }
    }

    private class ZipBombException(msg: String) : Exception(msg)

    private fun validateZipEntrySegments(rawName: String?): List<String>? {
        if (rawName.isNullOrBlank()) return null
        val trimmed = rawName.trimEnd('/')
        if (trimmed.isEmpty()) return emptyList()
        if (rawName.startsWith("/") || rawName.startsWith("\\") ||
            rawName.contains('\\') || rawName.contains('\u0000') ||
            rawName.any { it.code < 32 }
        ) {
            return null
        }
        if (rawName.length >= 2 && rawName[0].isLetter() && rawName[1] == ':') {
            return null
        }
        val lower = rawName.lowercase(Locale.ROOT)
        if (lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%25") || lower.contains("%00")) {
            return null
        }
        val parts = trimmed.split('/')
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) {
            return null
        }
        return parts
    }

    private fun detectZipSymlinkEntry(zipFile: File): String? {
        val hit = inspectZipCentralDirectory(zipFile) ?: return null
        return if (hit.first == "SYMLINK_FORBIDDEN") hit.second else null
    }

    private fun inspectZipCentralDirectory(zipFile: File): Pair<String, String>? {
        val len = zipFile.length()
        if (len < 22L) return null
        return try {
            RandomAccessFile(zipFile, "r").use { raf ->
                val searchWindow = minOf(len, 65_557L).toInt()
                val tailOffset = len - searchWindow
                raf.seek(tailOffset)
                val tail = ByteArray(searchWindow)
                raf.readFully(tail)

                var eocdRel = -1
                for (i in searchWindow - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                    ) {
                        val commentLen = ((tail[i + 20].toInt() and 0xFF) or ((tail[i + 21].toInt() and 0xFF) shl 8))
                        if (i + 22 + commentLen == searchWindow) {
                            eocdRel = i
                            break
                        }
                    }
                }
                if (eocdRel < 0) return@use null

                val eocdBuf = ByteBuffer.wrap(tail, eocdRel, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
                val cdEntries = eocdBuf.getShort(10).toInt() and 0xFFFF
                val cdOffset = eocdBuf.getInt(16).toLong() and 0xFFFFFFFFL
                if (cdOffset >= len) return@use null

                raf.seek(cdOffset)
                val hdr = ByteArray(46)
                for (idx in 0 until minOf(cdEntries, MAX_ZIP_ENTRIES + 5)) {
                    if (raf.filePointer + 46 > len) break
                    raf.readFully(hdr)
                    val cd = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
                    if (cd.getInt(0) != 0x02014B50) break
                    val versionMadeBy = cd.getShort(4).toInt() and 0xFFFF
                    val hostOs = (versionMadeBy ushr 8) and 0xFF
                    val gpFlags = cd.getShort(8).toInt() and 0xFFFF
                    val nameLen = cd.getShort(28).toInt() and 0xFFFF
                    val extraLen = cd.getShort(30).toInt() and 0xFFFF
                    val commentLen = cd.getShort(32).toInt() and 0xFFFF
                    val extAttrs = cd.getInt(38)
                    val unixMode = (extAttrs ushr 16) and 0xFFFF

                    val nameBytes = ByteArray(minOf(nameLen, 4096))
                    if (nameBytes.isNotEmpty()) raf.readFully(nameBytes)
                    if (nameLen > nameBytes.size) raf.skipBytes(nameLen - nameBytes.size)
                    if (extraLen + commentLen > 0) raf.skipBytes(extraLen + commentLen)

                    val entryName = String(nameBytes, Charsets.UTF_8)
                    if ((gpFlags and 0x1) != 0) {
                        return@use "ENCRYPTED_ARCHIVE_UNSUPPORTED" to entryName
                    }
                    val isUnix = hostOs == 3 || hostOs == 19
                    if (isUnix && (unixMode and 0xF000) == 0xA000) {
                        return@use "SYMLINK_FORBIDDEN" to entryName
                    }
                }
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveNode(root: AndroidFileHandler.SafNode, segments: List<String>): AndroidFileHandler.SafNode? {
        var cur: AndroidFileHandler.SafNode = root
        for (seg in segments) {
            cur = cur.findChild(seg) ?: return null
            if (!cur.exists) return null
        }
        return cur
    }

    private fun ensureParentDirs(root: AndroidFileHandler.SafNode, segments: List<String>): AndroidFileHandler.SafNode? {
        var cur: AndroidFileHandler.SafNode = root
        for (seg in segments) {
            val existing = cur.findChild(seg)
            cur = when {
                existing == null -> cur.createChildDirectory(seg) ?: return null
                existing.isDirectory -> existing
                else -> return null
            }
        }
        return cur
    }

    private fun copySafStream(src: AndroidFileHandler.SafNode, dst: AndroidFileHandler.SafNode): Long? {
        val ins = src.openInputStream() ?: return null
        val out = dst.openOutputStream(true) ?: run {
            try { ins.close() } catch (_: Exception) {}
            return null
        }
        return try {
            var total = 0L
            ins.use { input ->
                out.use { output ->
                    val buf = ByteArray(8192)
                    while (true) {
                        val r = input.read(buf)
                        if (r <= 0) break
                        total += r
                        output.write(buf, 0, r)
                    }
                    output.flush()
                }
            }
            total
        } catch (_: Exception) {
            null
        }
    }

    private fun computeSha256(node: AndroidFileHandler.SafNode): String? {
        val ins = node.openInputStream() ?: return null
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            ins.use { src ->
                val buf = ByteArray(8192)
                while (true) {
                    val r = src.read(buf)
                    if (r <= 0) break
                    md.update(buf, 0, r)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun guessMime(fileName: String): String {
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        COMMON_MIME[ext]?.let { return it }
        val platformMime = try {
            MimeTypeMap.getSingleton()?.getMimeTypeFromExtension(ext)
        } catch (_: Throwable) {
            null
        }
        return platformMime?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
    }
}
