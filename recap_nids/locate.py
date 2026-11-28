"""Find publisher files under a download directory by their publisher-relative path (longest common path suffix wins)."""
import os
from pathlib import Path


class Index:
    """All files under a download directory, indexed by file name (symbolic links to folders are followed)."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.by_name = {}
        for dp, _, fns in os.walk(self.root, followlinks=True):
            for fn in fns:
                self.by_name.setdefault(fn, []).append(Path(dp) / fn)

    def find(self, relpath):
        """All files whose path shares the longest suffix with relpath (a unique hit is a list of one)."""
        parts = Path(relpath).parts
        best, score = [], 0
        # Candidates share the file name; compare their parent folders from the innermost outwards and keep the longest match.
        for c in self.by_name.get(parts[-1], []):
            k = 0
            while k < len(parts) and k < len(c.parts) and c.parts[-1 - k] == parts[-1 - k]:
                k += 1
            if k > score:
                best, score = [c], k
            elif k == score:
                best.append(c)
        return best
