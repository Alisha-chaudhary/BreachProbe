"""
BreachProbe Hashing Module

Centralized cryptographic operations.
All plaintext hashing happens here; other modules work only with hashes.

Security Principles:
- Single responsibility: hashing only
- Deterministic: same input → same output
- No plaintext passed to other modules
- Constant-time comparisons where needed
"""

import hashlib
import hmac
from typing import Optional

from .config import (
    HASH_ALGORITHM,
    HASH_SHORT_LENGTH,
    HASH_ENCODING,
)
from .exceptions import HashError


class Hasher:
    """
    Centralized hashing engine.
    
    All cryptographic operations go through this class.
    Ensures consistent hashing across the application.
    """
    
    def __init__(self, algorithm: str = HASH_ALGORITHM):
        """
        Initialize hasher with specified algorithm.
        
        Args:
            algorithm: Hash algorithm (default: 'sha256')
        
        Raises:
            HashError: If algorithm is not available
        """
        self.algorithm = algorithm
        
        # Verify algorithm is available
        try:
            hashlib.new(algorithm, b'test')
        except ValueError:
            raise HashError(
                f"Hash algorithm '{algorithm}' is not available.",
                f"Use 'sha256' or another available algorithm."
            )
    
    def hash(self, plaintext: str) -> str:
        """
        Hash plaintext using configured algorithm.
        
        Args:
            plaintext: String to hash
        
        Returns:
            Hex string of hash digest
        
        Raises:
            HashError: If hashing fails
        
        Example:
            >>> hasher = Hasher()
            >>> email_hash = hasher.hash("user@example.com")
            >>> # Returns: "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
        """
        if not isinstance(plaintext, str):
            raise HashError(
                f"Cannot hash non-string input: {type(plaintext)}",
                "Input must be a string."
            )
        
        try:
            hash_obj = hashlib.new(self.algorithm)
            hash_obj.update(plaintext.encode(HASH_ENCODING))
            return hash_obj.hexdigest()
        except Exception as e:
            raise HashError(
                f"Hashing failed: {str(e)}",
                "Ensure input is valid UTF-8 text."
            )
    
    def hash_short(self, plaintext: str, length: int = HASH_SHORT_LENGTH) -> str:
        """
        Hash plaintext and return first N characters.
        
        Used for email indexing (shorter hash = faster set lookup).
        
        Args:
            plaintext: String to hash
            length: Number of characters to return (default: 16)
        
        Returns:
            First N characters of hex digest
        
        Example:
            >>> hasher = Hasher()
            >>> short_hash = hasher.hash_short("user@example.com")
            >>> # Returns: "a1b2c3d4e5f6g7h8" (first 16 chars)
        """
        full_hash = self.hash(plaintext)
        return full_hash[:length]
    
    def hash_hmac(self, plaintext: str, key: str) -> str:
        """
        Hash plaintext using HMAC with provided key.
        
        Used for pattern hashing (adds username as context).
        Ensures same password with different usernames → different hashes.
        
        Args:
            plaintext: String to hash (typically password)
            key: Key for HMAC (typically username)
        
        Returns:
            Hex string of HMAC digest
        
        Raises:
            HashError: If HMAC computation fails
        
        Example:
            >>> hasher = Hasher()
            >>> pattern_hash = hasher.hash_hmac("myPassword123", "john")
            >>> # Different usernames → different hashes
            >>> pattern_hash2 = hasher.hash_hmac("myPassword123", "jane")
            >>> assert pattern_hash != pattern_hash2
        """
        try:
            h = hmac.new(
                key.encode(HASH_ENCODING),
                plaintext.encode(HASH_ENCODING),
                hashlib.sha256
            )
            return h.hexdigest()
        except Exception as e:
            raise HashError(
                f"HMAC computation failed: {str(e)}",
                "Ensure both key and plaintext are valid UTF-8."
            )
    
    def verify_hash(self, plaintext: str, hash_value: str) -> bool:
        """
        Verify plaintext matches given hash.
        
        Uses constant-time comparison to prevent timing attacks.
        
        Args:
            plaintext: String to hash
            hash_value: Expected hash value
        
        Returns:
            True if hash matches, False otherwise
        
        Example:
            >>> hasher = Hasher()
            >>> email = "user@example.com"
            >>> email_hash = hasher.hash(email)
            >>> assert hasher.verify_hash(email, email_hash) == True
            >>> assert hasher.verify_hash("wrong@example.com", email_hash) == False
        """
        computed_hash = self.hash(plaintext)
        # Use constant-time comparison (timing-attack resistant)
        return hmac.compare_digest(computed_hash, hash_value)
    
    @staticmethod
    def is_valid_hash(hash_value: str, algorithm: str = HASH_ALGORITHM) -> bool:
        """
        Check if string is a valid hash in given algorithm.
        
        Args:
            hash_value: String to validate
            algorithm: Hash algorithm (default: sha256)
        
        Returns:
            True if valid hex string of correct length for algorithm
        
        Example:
            >>> Hasher.is_valid_hash("a1b2c3d4...")  # 64 chars = sha256
            True
            >>> Hasher.is_valid_hash("invalid", "sha256")
            False
        """
        # SHA256 produces 64 hex characters
        expected_length = {
            'sha256': 64,
            'sha1': 40,
            'md5': 32,
        }.get(algorithm, 0)
        
        if len(hash_value) != expected_length:
            return False
        
        try:
            int(hash_value, 16)  # Verify all chars are valid hex
            return True
        except ValueError:
            return False


# ============================================================================
# CONVENIENCE FUNCTIONS (Module-level API)
# ============================================================================

# Create default hasher instance
_default_hasher = Hasher()


def sha256_hash(plaintext: str) -> str:
    """
    Hash text using SHA256.
    
    Convenience function using default hasher.
    
    Args:
        plaintext: String to hash
    
    Returns:
        64-character hex string
    
    Raises:
        HashError: If hashing fails
    
    Example:
        >>> email_hash = sha256_hash("user@example.com")
    """
    return _default_hasher.hash(plaintext)


def sha256_hash_short(plaintext: str, length: int = HASH_SHORT_LENGTH) -> str:
    """
    Hash text and return first N characters.
    
    Args:
        plaintext: String to hash
        length: Number of characters to return
    
    Returns:
        First N characters of hash
    
    Example:
        >>> short_hash = sha256_hash_short("user@example.com")
    """
    return _default_hasher.hash_short(plaintext, length)


def hash_email(email: str) -> str:
    """
    Hash email address for breach lookup.
    
    Includes normalization (lowercase) before hashing.
    
    Args:
        email: Email address
    
    Returns:
        SHA256 hash of normalized email
    
    Example:
        >>> h = hash_email("User@Example.COM")
        >>> # Returns hash of "user@example.com"
    """
    normalized = email.lower().strip()
    return sha256_hash(normalized)


def hash_password(password: str) -> str:
    """
    Hash password for breach lookup.
    
    Args:
        password: Password string (plaintext)
    
    Returns:
        SHA256 hash of password
    
    Example:
        >>> pwd_hash = hash_password("mySecurePass123")
    """
    return sha256_hash(password)


def hash_pattern(pattern: str, username: str, salt: Optional[str] = None) -> str:
    """
    Hash pattern for pattern database lookup.
    
    Uses HMAC to include username context (same password with different
    usernames produces different hashes).
    
    Args:
        pattern: Pattern string (e.g., password)
        username: Username for context
        salt: Optional additional salt
    
    Returns:
        HMAC-SHA256 hash
    
    Example:
        >>> hash1 = hash_pattern("password123", "john")
        >>> hash2 = hash_pattern("password123", "jane")
        >>> assert hash1 != hash2  # Different usernames = different hashes
    """
    key = username.lower().strip()
    if salt:
        key = f"{key}:{salt}"
    return _default_hasher.hash_hmac(pattern, key)


def verify_hash(plaintext: str, hash_value: str) -> bool:
    """
    Verify plaintext matches given hash.
    
    Uses constant-time comparison (timing-attack resistant).
    
    Args:
        plaintext: String to verify
        hash_value: Expected hash value
    
    Returns:
        True if match, False otherwise
    
    Example:
        >>> email = "user@example.com"
        >>> email_hash = sha256_hash(email)
        >>> assert verify_hash(email, email_hash) == True
    """
    return _default_hasher.verify_hash(plaintext, hash_value)


def is_valid_hash(hash_value: str) -> bool:
    """
    Check if string is a valid SHA256 hash.
    
    Args:
        hash_value: String to validate
    
    Returns:
        True if valid 64-character hex string
    
    Example:
        >>> is_valid_hash("a1b2c3d4...")  # Valid 64-char hex
        True
        >>> is_valid_hash("invalid")
        False
    """
    return Hasher.is_valid_hash(hash_value, HASH_ALGORITHM)


# ============================================================================
# TESTING & DEBUGGING
# ============================================================================

if __name__ == '__main__':
    print("BreachProbe Hashing Module - Test Examples\n")
    
    hasher = Hasher()
    
    # Test email hashing
    email = "user@example.com"
    email_hash = hash_email(email)
    print(f"Email: {email}")
    print(f"Hash: {email_hash}")
    print(f"Short Hash: {sha256_hash_short(email)}")
    print()
    
    # Test password hashing
    password = "MyPassword123!"
    pwd_hash = hash_password(password)
    print(f"Password: {'*' * len(password)}")
    print(f"Hash: {pwd_hash}")
    print()
    
    # Test pattern hashing
    username = "john"
    pattern_hash = hash_pattern(password, username)
    print(f"Username: {username}")
    print(f"Pattern Hash (password + username): {pattern_hash}")
    print()
    
    # Test verification
    print("Verification Tests:")
    print(f"Email hash matches: {verify_hash(email, email_hash)}")
    print(f"Wrong email matches: {verify_hash('wrong@example.com', email_hash)}")
    print()
    
    # Test hash validation
    print("Hash Validation:")
    print(f"Valid hash: {is_valid_hash(email_hash)}")
    print(f"Invalid hash: {is_valid_hash('not_a_hash')}")
    print()
    
    # Test determinism
    print("Determinism Test (same input = same output):")
    hash1 = sha256_hash("test")
    hash2 = sha256_hash("test")
    print(f"First hash:  {hash1}")
    print(f"Second hash: {hash2}")
    print(f"Match: {hash1 == hash2}")
