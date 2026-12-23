"""Every limit and timeout in one place. Sizes are bytes, times are seconds."""

MB = 1024 * 1024

# Scan
SCAN_DEADLINE = 300
FINALIZE_RESERVE = 20
MAX_QUEUED = 10

# Intake
FETCH_MAX_DISK = 250 * MB
MAX_TREE_ENTRIES = 50_000
MAX_WRITTEN = 150 * MB
MAX_FILE = 2 * MB
MAX_LOCKFILE = 20 * MB
MIN_FREE_DISK = 1024 * MB
MAX_DEST_PATH = 240
MAX_TREE_PATH_BYTES = 4096
RESOLVE_TIMEOUT = 20
FETCH_TIMEOUT = 150
HISTORY_COMMITS = 5_000  # the newest ones, to look for old secrets
METADATA_TIMEOUT = 8

# Safety gate
SAFETY_MAX_FILE = 50 * MB  # a larger file is reported and never read
SAFETY_MAX_UNPACKED = 500 * MB  # all archives of a repository together
SAFETY_MAX_MEMBER = 16 * MB  # a larger member is measured, but its content is not inspected
SAFETY_MAX_ARCHIVE_DEPTH = 3
SAFETY_MAX_ARCHIVE_ENTRIES = 20_000  # all archives of a repository together
SAFETY_MAX_FOLDER_DEPTH = 64
SAFETY_BOMB_RATIO = 100  # unpacked size / stored size. Ordinary files stay far below this.
SAFETY_MEMORY = 1024 * MB
SAFETY_CPU = 120
SAFETY_TIMEOUT = 120

# Processes
JOB_MEMORY = 3 * 1024 * MB
MAX_CPU = 900  # added up over threads. Gitleaks, the hungriest check, needs about 100 for MAX_WRITTEN.
MAX_PROCESSES = 32
OUTPUT_CAP = 64 * MB
STDERR_KEEP = 64 * 1024
MAX_COMMAND_CHARS = 24_000
KILL_WAIT = 3

# Checks
CHECK_TIMEOUTS = {
    "ruff": 60,
    "eslint": 120,
    "pmd": 120,
    "gitleaks": 120,
    "history": 150,  # with the download of the old versions
    "osv": 90,
    "readme": 30,
    "links": 30,
}

# Fix button
FIX_DEADLINE = 300
FIX_TOOL_TIMEOUT = 120
MAX_SHOWN_CHANGES = 200  # of one file
MAX_CHANGE_CHARS = 2000

# Findings
MAX_FINDINGS_PER_CHECK = 10_000
EXCERPT_LINES = 10
EXCERPT_CONTEXT = 2
EXCERPT_LINE_CHARS = 240
FINGERPRINT_LINES = 5
MAX_EXCLUSION_EXAMPLES = 200
MAX_TEXT = 500

# Cleanup
CLEANUP_BUDGET = 5
