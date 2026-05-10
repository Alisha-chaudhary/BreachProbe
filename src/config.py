"""
BreachProbe Configuration Module

All constants, thresholds, and defaults in one place.
Easy to customize without touching other modules.
"""

import os
from pathlib import Path

# ============================================================================
# VERSION
# ============================================================================
VERSION = "1.0.0"
TOOL_NAME = "BreachProbe"

# ============================================================================
# RISK ASSESSMENT THRESHOLDS
# ============================================================================
RISK_THRESHOLDS = {
    'LOW': (0, 30),
    'MEDIUM': (31, 65),
    'HIGH': (66, 85),
    'CRITICAL': (86, 100)
}

# Risk level -> Emoji mapping for CLI
RISK_EMOJI = {
    'LOW': '✓',
    'MEDIUM': '⚠',
    'HIGH': '✗',
    'CRITICAL': '🔴'
}

# ============================================================================
# RISK SCORING WEIGHTS
# ============================================================================
# Must sum to 1.0
WEIGHT_BREACH = 0.60          # Breach detection signal
WEIGHT_PATTERN = 0.35         # Pattern weakness signal
WEIGHT_FREQUENCY = 0.05       # Common password signal

# Verify weights sum to 1.0
assert abs(WEIGHT_BREACH + WEIGHT_PATTERN + WEIGHT_FREQUENCY - 1.0) < 0.001, \
    "Risk weights must sum to 1.0"

# ============================================================================
# BREACH SIGNAL CALCULATION
# ============================================================================
BREACH_BASE_SCORE = 60        # Base score for any breach found
BREACH_SCORE_PER_ADDITIONAL = 3  # Add 3 points per extra breach (capped at 40)
BREACH_BONUS_CAP = 40         # Max additional points from multiple breaches

# ============================================================================
# PATTERN WEIGHTS (Individual pattern risk)
# ============================================================================
PATTERN_WEIGHTS = {
    'username_in_password': 0.90,
    'reversed_username': 0.85,
    'leet_username': 0.70,
    'dictionary_word': 0.75,
    'repeated_digits': 0.60,
    'keyboard_walk': 0.70,
    'date_pattern': 0.65,
    'short_password': 0.50,
}

# ============================================================================
# INPUT VALIDATION LIMITS
# ============================================================================
MAX_EMAIL_LENGTH = 320        # RFC 5322 limit
MAX_PASSWORD_LENGTH = 256     # Prevent DoS via huge passwords
MAX_USERNAME_LENGTH = 64      # Reasonable limit
MAX_BATCH_SIZE = 100000       # Max lines in batch file
MIN_PASSWORD_LENGTH = 1       # Allow any non-empty password

# Email pattern (basic, not RFC-complete)
EMAIL_PATTERN = r'^[^@]+@[^@]+\.[^@]+$'

# ============================================================================
# HASHING CONFIGURATION
# ============================================================================
HASH_ALGORITHM = 'sha256'     # Standard secure hash
HASH_SHORT_LENGTH = 16        # First 16 hex chars for email indexing
HASH_ENCODING = 'utf-8'       # String encoding for hash input

# ============================================================================
# DATASET CONFIGURATION
# ============================================================================
DEFAULT_DATASET_PATH = Path('./data')
DEFAULT_BREACHES_PATH = DEFAULT_DATASET_PATH / 'breaches'
DEFAULT_PATTERNS_PATH = DEFAULT_DATASET_PATH / 'patterns'

DATASET_FORMAT = 'jsonl'      # JSON Lines format
DATASET_ENCODING = 'utf-8'

# Expected dataset structure
REQUIRED_BREACH_FIELDS = ['source', 'email_hash']  # Minimal required
OPTIONAL_BREACH_FIELDS = ['password_hash', 'breach_date', 'severity', 'count']

REQUIRED_PATTERN_FIELDS = ['pattern_type', 'pattern_hash', 'weight']
OPTIONAL_PATTERN_FIELDS = ['prevalence', 'description']

# ============================================================================
# DICTIONARY CONFIGURATION (for pattern detection)
# ============================================================================
COMMON_WORDS_FILE = DEFAULT_PATTERNS_PATH / 'dictionary.csv'

# Default common words (if file not available)
DEFAULT_COMMON_WORDS = [
    'password', 'admin', 'letmein', '123456', 'qwerty',
    'welcome', 'monkey', '1234', 'dragon', 'master'
]

# ============================================================================
# LOGGING CONFIGURATION
# ============================================================================
DEFAULT_LOG_PATH = Path('./logs')
DEFAULT_LOG_FILE = DEFAULT_LOG_PATH / 'breachprobe.log'
DEFAULT_AUDIT_LOG_FILE = DEFAULT_LOG_PATH / 'audit.jsonl'

LOG_LEVELS = {
    'DEBUG': 0,
    'INFO': 1,
    'WARNING': 2,
    'ERROR': 3,
    'CRITICAL': 4
}

DEFAULT_LOG_LEVEL = 'INFO'
DEFAULT_VERBOSITY = 0  # 0, 1, 2, 3 for -v, -vv, -vvv

# ============================================================================
# CLI DEFAULTS
# ============================================================================
DEFAULT_OUTPUT_FORMAT = 'table'  # table, json, markdown
DEFAULT_QUIET_MODE = False
DEFAULT_OFFLINE_MODE = True  # Explicitly offline

# Exit codes
EXIT_CODE_CLEAN = 0            # Credential is clean
EXIT_CODE_BREACHED = 1         # Credential found in breach
EXIT_CODE_RISKY = 2            # Weak patterns detected
EXIT_CODE_ERROR = 3            # Unexpected error

# ============================================================================
# RECOMMENDATION MESSAGES
# ============================================================================
RECOMMENDATIONS = {
    'CRITICAL': {
        'breached': '🔴 CRITICAL: Credentials found in breaches. Change password immediately. Consider identity theft monitoring.',
        'weak_pattern': '🔴 CRITICAL: Multiple weak patterns detected. Change password now.',
        'default': '🔴 CRITICAL: High risk detected. Immediate action required.'
    },
    'HIGH': {
        'breached': '⚠️  HIGH: Credentials in known breaches. Change password soon.',
        'weak_pattern': '⚠️  HIGH: Weak password patterns detected. Update password with stronger variants.',
        'default': '⚠️  HIGH: Risk factors detected. Update credentials soon.'
    },
    'MEDIUM': {
        'default': '⚡ MEDIUM: Some risk factors detected. Consider updating when convenient.'
    },
    'LOW': {
        'default': '✓ LOW: Credential appears safe. Maintain good security practices.'
    }
}

# ============================================================================
# TIMING & PERFORMANCE
# ============================================================================
HASH_COMPUTATION_TIME_MS = 1   # Approximate milliseconds per email
DATASET_LOAD_TIME_ESTIMATE = 5 # Estimate seconds to load full dataset
MAX_SCAN_TIME_SECONDS = 30     # Timeout for single scan

# ============================================================================
# FEATURE FLAGS (For future use)
# ============================================================================
ENABLE_BLOOM_FILTER = False    # v1.5: Bloom filter optimization
ENABLE_API_MODE = False        # v2: Optional API verification
ENABLE_ML_SCORING = False      # v2: ML-based pattern scoring
ENABLE_PDF_EXPORT = False      # v2: PDF report generation

# ============================================================================
# ENVIRONMENT VARIABLE OVERRIDES
# ============================================================================
# Users can override via environment variables
DATASET_PATH = Path(os.getenv('BREACHPROBE_DATASET_PATH', str(DEFAULT_DATASET_PATH)))
LOG_PATH = Path(os.getenv('BREACHPROBE_LOG_PATH', str(DEFAULT_LOG_PATH)))
LOG_LEVEL = os.getenv('BREACHPROBE_LOG_LEVEL', DEFAULT_LOG_LEVEL)
VERBOSITY = int(os.getenv('BREACHPROBE_VERBOSITY', DEFAULT_VERBOSITY))
OFFLINE_MODE = os.getenv('BREACHPROBE_OFFLINE', 'true').lower() == 'true'

# ============================================================================
# SENSITIVE DATA PATTERNS (For logging/debugging)
# ============================================================================
# Fields that should NEVER be logged or displayed
SENSITIVE_FIELDS = ['password', 'plaintext', 'secret', 'api_key']

# ============================================================================
# DISCLAIMER TEXT
# ============================================================================
DISCLAIMER = """
BreachProbe is an offline breach intelligence tool for personal security auditing.

⚠️  Limitations:
- Data is only as fresh as your last dataset update
- Hashed datasets may have limitations in accuracy
- Should not be used as sole factor for security decisions
- Always verify results with official breach notifications

❌ Misuse will be addressed:
- Do not use to target, harass, or discriminate against individuals
- Do not use credentials obtained through BreachProbe for unauthorized access
- Do not sell or share credential information
- Unauthorized access to credentials may violate computer fraud laws

By using BreachProbe, you accept these terms and agree to use it ethically.
"""

# ============================================================================
# TESTING CONFIGURATION
# ============================================================================
TEST_MODE = os.getenv('BREACHPROBE_TEST_MODE', 'false').lower() == 'true'
TEST_DATASET_SIZE = 1000  # Small dataset for testing

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def get_risk_level_from_score(score: float) -> str:
    """Get risk level name from numeric score."""
    for level, (low, high) in RISK_THRESHOLDS.items():
        if low <= score <= high:
            return level
    return 'CRITICAL'


def get_recommendation(level: str, reason: str = 'default') -> str:
    """Get recommendation message for risk level and reason."""
    if level in RECOMMENDATIONS:
        if reason in RECOMMENDATIONS[level]:
            return RECOMMENDATIONS[level][reason]
        elif 'default' in RECOMMENDATIONS[level]:
            return RECOMMENDATIONS[level]['default']
    return RECOMMENDATIONS.get('LOW', {}).get('default', 'No risk detected.')


def ensure_directories() -> None:
    """Create required directories if they don't exist."""
    for path in [DEFAULT_DATASET_PATH, DEFAULT_BREACHES_PATH, 
                 DEFAULT_PATTERNS_PATH, DEFAULT_LOG_PATH]:
        path.mkdir(parents=True, exist_ok=True)


if __name__ == '__main__':
    # Print current configuration
    print(f"BreachProbe {VERSION} Configuration")
    print(f"Dataset Path: {DATASET_PATH}")
    print(f"Log Path: {LOG_PATH}")
    print(f"Risk Thresholds: {RISK_THRESHOLDS}")
    print(f"Risk Weights: Breach={WEIGHT_BREACH}, Pattern={WEIGHT_PATTERN}, Frequency={WEIGHT_FREQUENCY}")
    print(f"Offline Mode: {OFFLINE_MODE}")
    print(f"Test Mode: {TEST_MODE}")
