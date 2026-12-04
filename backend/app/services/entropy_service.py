import math
from collections import Counter


class EntropyService:

    def get_status(self):
        return {
            "service": "Entropy Service",
            "status": "ready"
        }

    def calculate_entropy(self, data):
        if not data:
            return 0.0

        data_length = len(data)
        frequencies = Counter(data)

        entropy = 0.0

        for count in frequencies.values():
            probability = count / data_length
            entropy -= probability * math.log2(probability)

        return round(entropy, 2)

    def get_summary(self, file):
        try:
            data = file.file.read()
            return {
                "entropy": self.calculate_entropy(data)
            }
        finally:
            file.file.seek(0)


entropy_service = EntropyService()
