import os
import secrets
import string

class FileShredder:
    def __init__(self, file_path):
        self.file_path = file_path

    def shred(self, passes=3):
        """Best-effort overwrite the file, then rename and delete it."""
        if not os.path.exists(self.file_path):
            return {"success": False, "error": "File does not exist."}

        if not isinstance(passes, int) or isinstance(passes, bool) or passes < 1:
            return {"success": False, "error": "Passes must be a positive integer."}

        if not os.path.isfile(self.file_path):
            return {"success": False, "error": "Path is not a regular file."}

        try:
            file_size = os.path.getsize(self.file_path)
            
            # 1. Overwrite passes in place (non-append rb+ so seek(0) overwrites existing blocks)
            if file_size > 0:
                with open(self.file_path, "rb+", buffering=0) as f:
                    for p in range(1, passes + 1):
                        f.seek(0)
                        written = 0
                        chunk_size = 4096
                        while written < file_size:
                            bytes_to_write = min(chunk_size, file_size - written)
                            
                            # Alternate between random bytes and zero bytes
                            if p % 2 == 0:
                                payload = b"\x00" * bytes_to_write
                            else:
                                payload = os.urandom(bytes_to_write)
                                
                            f.write(payload)
                            written += bytes_to_write
                            
                        f.flush()
                        os.fsync(f.fileno())

            # 2. Rename file to a unique random name to destroy directory metadata
            parent_dir = os.path.dirname(os.path.abspath(self.file_path))
            for _ in range(16):
                rand_name = "".join(secrets.choice(string.ascii_letters) for _ in range(12))
                temp_renamed_path = os.path.join(parent_dir, rand_name)
                if not os.path.exists(temp_renamed_path):
                    break
            else:
                raise FileExistsError("Could not allocate unique temporary filename for shred.")
            
            os.rename(self.file_path, temp_renamed_path)
            
            # 3. Remove the renamed file
            os.remove(temp_renamed_path)
            
            return {
                "success": True,
                "file_wiped": os.path.basename(self.file_path),
                "passes_completed": passes,
                "bytes_shredded": file_size
            }

        except Exception as e:
            return {"success": False, "error": str(e)}
