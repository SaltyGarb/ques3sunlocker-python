import os

# Directory containing the bundled keymaster/libqsee runtime data files
# (keymaster_b.img, tz_b.img, km_words.json, libqsee_words.json, tz_libs_syms.json).
# The application sets Q3_TW_DIR before importing these modules; when running
# the modules directly from the source tree this falls back to this file's dir.
TW = os.environ.get('Q3_TW_DIR') or os.path.dirname(os.path.abspath(__file__))
