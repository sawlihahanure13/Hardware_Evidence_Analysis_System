from pathlib import Path

from forensic.hashing import EvidenceHasher


class EvidenceCollector:

    def __init__(self, database):
        self.database = database

    def collect(
        self,
        case_id,
        evidence_number,
        file_path
    ):

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                "Evidence file does not exist."
            )

        if not path.is_file():
            raise ValueError(
                "Selected evidence is not a file."
            )

        hashes = EvidenceHasher.calculate(
            str(path)
        )

        file_size = path.stat().st_size

        evidence_id = self.database.add_evidence(

            evidence_number=evidence_number,

            case_id=case_id,

            file_name=path.name,

            file_path=str(path.absolute()),

            file_size=file_size,

            md5=hashes["md5"],

            sha1=hashes["sha1"],

            sha256=hashes["sha256"],

            sha512=hashes["sha512"]
        )

        if evidence_id is None:
            raise ValueError(
                "Evidence number already exists."
            )

        return {

            "id": evidence_id,

            "evidence_number":
                evidence_number,

            "file_name":
                path.name,

            "file_path":
                str(path.absolute()),

            "file_size":
                file_size,

            "md5":
                hashes["md5"],

            "sha1":
                hashes["sha1"],

            "sha256":
                hashes["sha256"],

            "sha512":
                hashes["sha512"]
        }