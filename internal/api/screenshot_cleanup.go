package api

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// unlinkOrphanScreenshots is the shared, idempotent screenshot cleanup helper.
// It is called only after the reset transaction commits, with the paths of rows
// that were just deleted. A path is unlinked only when it resolves inside the
// configured screenshots directory AND no surviving screenshots row still
// references it (another project can share a cached file). Repeating the call,
// or a missing file, is a no-op. Paths outside the configured directory are
// ignored so a poisoned database row can never delete arbitrary files.
func (h *Handler) unlinkOrphanScreenshots(paths []string) {
	if h == nil || h.db == nil || h.cfg == nil || len(paths) == 0 {
		return
	}
	base := strings.TrimSpace(h.cfg.ScreenshotsDir)
	if base == "" {
		return
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return
	}
	// The configured directory may itself be a symlink. Accept both spellings
	// as containment roots; all files we touch must resolve inside one of them.
	roots := []string{baseAbs}
	if realRoot, err := filepath.EvalSymlinks(baseAbs); err == nil && realRoot != baseAbs {
		roots = append(roots, realRoot)
	}

	seenRaw := make(map[string]bool, len(paths))
	seenResolved := make(map[string]bool, len(paths))
	for _, raw := range paths {
		raw = strings.TrimSpace(raw)
		if raw == "" || seenRaw[raw] {
			continue
		}
		seenRaw[raw] = true

		rawAbs := raw
		if !filepath.IsAbs(rawAbs) {
			rawAbs = filepath.Join(baseAbs, rawAbs)
		}
		rawAbs, err = filepath.Abs(rawAbs)
		if err != nil || !insideAnyRoot(roots, rawAbs) {
			continue
		}
		// Resolve symlinks too: a symlink inside the screenshots directory must
		// not be used to reach a file outside it.
		resolved := rawAbs
		if real, err := filepath.EvalSymlinks(resolved); err == nil {
			resolved = real
		}
		resolved = filepath.Clean(resolved)
		if !insideAnyRoot(roots, resolved) || seenResolved[resolved] {
			continue
		}
		seenResolved[resolved] = true

		// A surviving row may store the same cached file under a different
		// spelling: relative vs absolute, or via the symlinked directory vs
		// its real path. Check every spelling we can derive before unlinking,
		// including the bare relative path and each root's joined spelling.
		variants := []string{raw, rawAbs, resolved}
		for _, root := range roots {
			rel, err := filepath.Rel(root, resolved)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				continue
			}
			variants = append(variants, rel, filepath.Join(root, rel))
		}
		if h.screenshotPathReferenced(variants) {
			continue // still in use by a surviving row
		}
		_ = os.Remove(resolved) // ignore not-exist: repeated cleanup is safe
	}
}

// screenshotPathReferenced checks the surviving screenshots rows for any of
// the equivalent spellings of one candidate file.
func (h *Handler) screenshotPathReferenced(variants []string) bool {
	seen := make(map[string]bool, len(variants))
	args := make([]any, 0, len(variants)*2)
	var conditions []string
	for _, v := range variants {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		conditions = append(conditions, "file_path=?", "thumbnail_path=?")
		args = append(args, v, v)
	}
	if len(args) == 0 {
		return false
	}
	query := `SELECT 1 FROM screenshots WHERE ` + strings.Join(conditions, " OR ") + ` LIMIT 1`
	var referenced int
	err := h.db.QueryRow(query, args...).Scan(&referenced)
	if err == nil {
		return true
	}
	return err != nil && !errors.Is(err, sql.ErrNoRows)
}

func insideAnyRoot(roots []string, candidate string) bool {
	for _, root := range roots {
		if insideDirectory(root, candidate) {
			return true
		}
	}
	return false
}

func insideDirectory(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
