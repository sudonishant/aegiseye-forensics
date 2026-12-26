import os
import re

class StegoScanner:
    def __init__(self, file_path):
        self.file_path = file_path
        self.signatures = {
            "jpeg": {
                "header": b"\xff\xd8\xff",
                "footer": b"\xff\xd9"
            },
            "png": {
                "header": b"\x89PNG\r\n\x1a\n",
                "footer": b"IEND\xae\x42\x60\x82" # Standard IEND block + CRC
            },
            "gif": {
                "header": b"GIF8",
                "footer": b"\x00\x3b"
            }
        }

    def detect_file_type(self, data):
        """Identify file type by checking header magic bytes."""
        for name, sig in self.signatures.items():
            if data.startswith(sig["header"]):
                return name
        return None

    @staticmethod
    def _find_jpeg_eof(data):
        """Locate the true JPEG EOI offset by walking markers and entropy-coded scans."""
        n = len(data)
        pos = 2
        while pos < n:
            if data[pos] != 0xFF:
                return None
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                return None
            marker = data[pos]
            pos += 1
            if marker == 0xD9:
                return pos
            if marker in (0x00, 0x01, 0xD8) or (0xD0 <= marker <= 0xD7):
                continue
            if pos + 2 > n:
                return None
            seg_len = int.from_bytes(data[pos:pos + 2], "big")
            if seg_len < 2 or pos + seg_len > n:
                return None
            pos += seg_len
            if marker == 0xDA:
                while pos < n:
                    idx = data.find(b"\xff", pos)
                    if idx == -1 or idx + 1 >= n:
                        return None
                    nxt = data[idx + 1]
                    if nxt == 0xFF:
                        pos = idx + 1
                    elif nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                        pos = idx + 2
                    elif nxt == 0xD9:
                        return idx + 2
                    else:
                        pos = idx
                        break
        return None

    @staticmethod
    def _find_png_eof(data):
        """Locate the true PNG IEND end offset by walking PNG chunks."""
        n = len(data)
        pos = 8
        while pos + 12 <= n:
            chunk_len = int.from_bytes(data[pos:pos + 4], "big")
            chunk_type = data[pos + 4:pos + 8]
            end = pos + 12 + chunk_len
            if end > n:
                return None
            if chunk_type == b"IEND":
                return end
            pos = end
        return None

    @staticmethod
    def _find_gif_eof(data):
        """Locate the true GIF trailer (0x3B) offset by walking GIF blocks."""
        n = len(data)
        if n < 13 or not (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")):
            return None
        pos = 13
        packed = data[10]
        if packed & 0x80:
            pos += 3 * (1 << ((packed & 0x07) + 1))

        def skip_subblocks(p):
            while p < n:
                sub_len = data[p]
                p += 1
                if sub_len == 0:
                    return p
                p += sub_len
            return None

        while pos < n:
            block = data[pos]
            pos += 1
            if block == 0x3B:
                return pos
            if block == 0x21:
                pos += 1
                pos = skip_subblocks(pos)
                if pos is None:
                    return None
            elif block == 0x2C:
                if pos + 9 > n:
                    return None
                lct_packed = data[pos + 8]
                pos += 9
                if lct_packed & 0x80:
                    pos += 3 * (1 << ((lct_packed & 0x07) + 1))
                if pos >= n:
                    return None
                pos += 1
                pos = skip_subblocks(pos)
                if pos is None:
                    return None
            else:
                return None
        return None

    def _find_true_eof(self, detected_type, data):
        """Find the structural end-of-image offset, falling back to first footer match."""
        if detected_type == "jpeg":
            eof = self._find_jpeg_eof(data)
        elif detected_type == "png":
            eof = self._find_png_eof(data)
        elif detected_type == "gif":
            eof = self._find_gif_eof(data)
        else:
            eof = None
        if eof is not None:
            return eof
        footer = self.signatures[detected_type]["footer"]
        footer_index = data.find(footer)
        return footer_index + len(footer) if footer_index != -1 else None

    def scan(self):
        """Scan the file for magic bytes mismatch, overlays, and injected payloads."""
        if not os.path.exists(self.file_path):
            return {"error": "File not found."}

        findings = []
        filename = os.path.basename(self.file_path)
        ext = os.path.splitext(filename)[1].lower().replace(".", "")

        try:
            with open(self.file_path, "rb") as f:
                data = f.read()

            file_size = len(data)
            
            # 1. Check Magic Bytes / Extension Match
            detected_type = self.detect_file_type(data)
            if detected_type:
                # Map extensions
                mapped_ext = "jpg" if detected_type == "jpeg" else detected_type
                cleaned_ext = "jpg" if ext == "jpeg" else ext
                
                if cleaned_ext != mapped_ext:
                    findings.append({
                        "type": "Magic Bytes Spoof",
                        "severity": "Critical",
                        "description": f"File extension is '{ext}', but actual binary header matches '{detected_type}'. This file may be trying to hide its true format.",
                        "remediation": "Do not execute or open this file in trusted environments. Rename it to its true format or inspect in sandbox."
                    })
            else:
                findings.append({
                    "type": "Unknown File Header",
                    "severity": "High",
                    "description": "File has an image extension, but does not start with standard JPEG, PNG, or GIF magic bytes.",
                    "remediation": "Analyze file in a sandboxed environment. File could be a binary executable renamed as an image."
                })

            # 2. Check for Overlay / Appended Data (Steganography)
            if detected_type and detected_type in self.signatures:
                overlay_start = self._find_true_eof(detected_type, data)
                
                if overlay_start is not None:
                    if overlay_start < file_size:
                        overlay_size = file_size - overlay_start
                        
                        # Only report overlays larger than 10 bytes (sometimes minor metadata padding exists)
                        if overlay_size > 15:
                            overlay_data = data[overlay_start:]
                            
                            # Inspect overlay for specific payloads
                            suspicious_strings = []
                            
                            # Look for embedded PHP/script tags
                            if b"<?php" in overlay_data or b"<?=" in overlay_data:
                                suspicious_strings.append("Embedded PHP code")
                            if b"<script>" in overlay_data or b"javascript:" in overlay_data:
                                suspicious_strings.append("Embedded JavaScript/HTML code")
                            if b"eval(" in overlay_data or b"system(" in overlay_data:
                                suspicious_strings.append("Execution function commands (eval/system)")
                            
                            # Look for ZIP header signature (PK\x03\x04)
                            is_zip = b"PK\x03\x04" in overlay_data
                            
                            desc = f"Detected {overlay_size} bytes of extra data appended after the image footer."
                            severity = "Medium"
                            if suspicious_strings:
                                desc += f" Found indicators of: {', '.join(suspicious_strings)}."
                                severity = "Critical"
                            elif is_zip:
                                desc += " Found embedded ZIP/Archive file signature (PK header). This could be a polyglot file."
                                severity = "High"

                            findings.append({
                                "type": "Appended Steganography / Overlay",
                                "severity": severity,
                                "description": desc,
                                "remediation": "Use an extraction tool (like binwalk or foremost) to extract the hidden payload, or strip the appended bytes using file editing tools."
                            })

            return {
                "scanned": True,
                "file_size": file_size,
                "detected_format": detected_type,
                "findings": findings
            }

        except Exception as e:
            return {"error": f"Steganography scan failed: {str(e)}"}
