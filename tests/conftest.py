import sys
from pathlib import Path

# make amzs3sigv4.py importable from any directory
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
