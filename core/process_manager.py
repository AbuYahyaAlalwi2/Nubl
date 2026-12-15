import hashlib
import json
import subprocess
import threading
from pathlib import Path

from computer_adapters import allowed_language


class ProcessManager:
    MAX_TIMEOUT_SECONDS = 30
    MAX_STREAM_OUTPUT_BYTES = 500_000
    MAX_IMAGE_BYTES = 50 * 1024 * 1024

    def __init__(
        self,
        working_directory,
        tesseract_executable,
        db=None,
        popen=None,
    ):
        self.working_directory = Path(working_directory).resolve()
        self.tesseract_executable = Path(tesseract_executable).resolve()
        self.db = db
        self.popen = popen or subprocess.Popen
        if not self.working_directory.is_dir():
            raise ValueError("مجلد عمل العمليات غير موجود.")
        if self.tesseract_executable.name.lower() not in {
            "tesseract.exe",
            "tesseract",
        }:
            raise PermissionError("يسمح مدير العمليات بتشغيل Tesseract فقط.")

    def run_tesseract(self, image_path, language="eng", timeout=30):
        image = Path(image_path).resolve()
        if not self.tesseract_executable.is_file():
            raise ValueError("ملف Tesseract غير موجود.")
        if not image.is_file():
            raise ValueError("صورة OCR غير موجودة.")
        if image.suffix.lower() not in {".png", ".jpg", ".jpeg"}:
            raise ValueError("ملف OCR يجب أن يكون PNG أو JPG.")
        if image.stat().st_size > self.MAX_IMAGE_BYTES:
            raise ValueError("صورة OCR تتجاوز الحد الأقصى.")
        if language not in allowed_language():
            raise ValueError("لغة OCR غير صالحة.")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise ValueError("مهلة العملية غير صالحة.")
        timeout = min(float(timeout), self.MAX_TIMEOUT_SECONDS)
        source_hash = self._hash_file(image)
        if self.db is not None:
            self.db.record_audit(
                "analyze",
                "ocr_input",
                source_hash,
                json.dumps(
                    {
                        "source_sha256": source_hash,
                        "filename": image.name,
                        "language": language,
                        "tool": "Tesseract",
                        "network_requests_made": 0,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        try:
            process = self.popen(
                [
                    str(self.tesseract_executable),
                    str(image),
                    "stdout",
                    "-l",
                    language,
                ],
                cwd=str(self.working_directory),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
        except OSError as error:
            raise RuntimeError("تعذر تشغيل Tesseract: {}".format(error)) from error

        stdout = bytearray()
        stderr = bytearray()
        output_exceeded = threading.Event()
        readers = [
            threading.Thread(
                target=self._read_limited,
                args=(process.stdout, stdout, output_exceeded, process),
                daemon=True,
            ),
            threading.Thread(
                target=self._read_limited,
                args=(process.stderr, stderr, output_exceeded, process),
                daemon=True,
            ),
        ]
        for reader in readers:
            reader.start()
        timed_out = False
        try:
            return_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            timed_out = True
            try:
                process.kill()
            except OSError:
                pass
            process.wait()
        for reader in readers:
            reader.join()
        if timed_out:
            raise RuntimeError("انتهت مهلة عملية OCR.")
        if output_exceeded.is_set():
            raise RuntimeError("تجاوزت مخرجات Tesseract الحد المسموح.")
        if return_code != 0:
            raise RuntimeError("فشل OCR برمز {}".format(return_code))
        return bytes(stdout).decode("utf-8", errors="replace")

    @classmethod
    def _read_limited(cls, stream, output, exceeded, process):
        while True:
            try:
                chunk = stream.read(65_536)
            except OSError:
                return
            if not chunk:
                return
            remaining = cls.MAX_STREAM_OUTPUT_BYTES - len(output)
            if len(chunk) > remaining:
                output.extend(chunk[:remaining])
                exceeded.set()
                try:
                    process.kill()
                except OSError:
                    pass
                return
            output.extend(chunk)

    @staticmethod
    def _hash_file(path):
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while True:
                block = source.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        return digest.hexdigest()
