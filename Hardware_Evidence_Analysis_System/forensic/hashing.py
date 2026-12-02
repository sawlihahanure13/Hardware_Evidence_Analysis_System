import hashlib
from pathlib import Path


class EvidenceHasher:

    CHUNK_SIZE = 1024 * 1024

    @staticmethod
    def calculate(file_path):

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"File not found: {file_path}"
            )

        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512()

        with open(path, "rb") as file:

            while True:

                chunk = file.read(
                    EvidenceHasher.CHUNK_SIZE
                )

                if not chunk:
                    break

                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                sha512.update(chunk)

        return {
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
            "sha512": sha512.hexdigest()
        }

    @staticmethod
    def verify(file_path, original_sha256):

        hashes = EvidenceHasher.calculate(file_path)

        return (
            hashes["sha256"].lower()
            == original_sha256.lower()
        )