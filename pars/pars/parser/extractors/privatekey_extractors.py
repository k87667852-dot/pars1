import re

class PrivateKeyExtractor:
    PATTERNS = {
        "Private Key (PEM/PKCS#8/RSA/ENCRYPTED)": r"-----BEGIN\s+(?:PRIVATE\s+KEY|RSA\s+PRIVATE\s+KEY|ENCRYPTED\s+PRIVATE\s+KEY)-----[\s\S]*?-----END\s+(?:PRIVATE\s+KEY|RSA\s+PRIVATE\s+KEY|ENCRYPTED\s+PRIVATE\s+KEY)-----",
        "OpenSSH Private Key": r"-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+OPENSSH\s+PRIVATE\s+KEY-----",
        "PGP Private Key": r"-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----[\s\S]*?-----END\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----",
        "WIF (Bitcoin private key, Base58)": r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b",
        "Raw hex private key (32 bytes / 64 hex)": r"\b(?:0x)?[A-Fa-f0-9]{64}\b",
        "BIP39 seed (mnemonic, 12/24 words)": r"\b(?:[a-z]{2,}\s){11,23}[a-z]{2,}\b",
        "Base64 32-byte (44 chars with padding)": r"\b[A-Za-z0-9+/]{43}=\b|\b[A-Za-z0-9+/]{44}==\b",
    }

    @classmethod
    def extract(cls, content):
        results = []
        for name, pattern in cls.PATTERNS.items():
            for match in re.finditer(pattern, content, re.IGNORECASE | re.DOTALL):
                results.append({'type': name, 'value': match.group(0), 'category': 'Private Key'})
        return results
