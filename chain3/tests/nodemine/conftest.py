import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
for d in (os.path.join(ROOT, "node"), ROOT, HERE, os.path.normpath(os.path.join(ROOT, ".."))):
    if d not in sys.path:
        sys.path.insert(0, d)
