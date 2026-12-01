package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sandy-t-shelvan/govcode/internal/modelpin"
)

// writeModelLaunch receives the canonical bundle directory and the selected
// model after signature and file checks.
func writeModelLaunch(w io.Writer, dir string, m *modelpin.Model, upstream bool) error {
	if m.Serve.NumCtx <= 0 {
		return fmt.Errorf("model %s has no valid launch context length", m.ID)
	}
	launch := struct {
		NumCtx       int    `json:"num_ctx"`
		ModelPath    string `json:"model_path"`
		ToolParser   string `json:"tool_parser,omitempty"`
		ChatTemplate string `json:"chat_template,omitempty"`
	}{NumCtx: m.Serve.NumCtx}
	if upstream {
		hasWeights := false
		for _, f := range m.Upstream.Files {
			if filepath.Ext(f.Path) == ".safetensors" {
				hasWeights = true
				break
			}
		}
		if !hasWeights || m.Serve.VLLMToolParser == "" {
			return fmt.Errorf("model %s requires pinned upstream safetensors and a vLLM tool parser", m.ID)
		}
		launch.ModelPath = filepath.Join(dir, "weights", m.ID)
		launch.ToolParser = m.Serve.VLLMToolParser
	} else {
		if len(m.Artifact.Files) != 1 || !strings.EqualFold(filepath.Ext(m.Artifact.Files[0].Path), ".gguf") {
			return fmt.Errorf("model %s: llama.cpp launch requires exactly one pinned GGUF artifact; multi-file inputs are unsupported", m.ID)
		}
		launch.ModelPath = filepath.Join(dir, "weights", m.Artifact.Files[0].Path)
	}
	if err := checkLaunchPath("model", launch.ModelPath); err != nil {
		return err
	}
	if !upstream {
		if tmpl := m.Serve.LlamaCppChatTemplate; tmpl != nil {
			launch.ChatTemplate = filepath.Join(dir, "weights", tmpl.Path)
			if err := checkLaunchPath("chat template", launch.ChatTemplate); err != nil {
				return err
			}
		}
		if err := modelpin.CheckSingleFileGGUF(launch.ModelPath); err != nil {
			return fmt.Errorf("model %s: %w", m.ID, err)
		}
	}
	return json.NewEncoder(w).Encode(launch)
}

// JSON preserves valid UTF-8 and both launchers use quoted arguments, but
// Bash command substitution strips trailing newlines and cannot carry NUL bytes.
func checkLaunchPath(kind, path string) error {
	if !filepath.IsAbs(path) || !utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return fmt.Errorf("unsupported launch %s path: must be absolute UTF-8 without control characters", kind)
	}
	return nil
}

// canonicalAbsPath resolves symlinks starting from an absolute path.
func canonicalAbsPath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		if filepath.VolumeName(path) != "" || (path != "" && os.IsPathSeparator(path[0])) {
			// Let filepath handle Windows drive-relative and rooted paths.
			abs, err := filepath.Abs(path)
			if err != nil {
				return "", err
			}
			return filepath.EvalSymlinks(abs)
		}
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		// Do not use Abs or Join here: cleaning would fold .. before
		// resolving a symlink in the path or working directory.
		path = cwd + string(filepath.Separator) + path
	}
	return filepath.EvalSymlinks(path)
}

// Resolve once and use the checked paths for verification and launch. In
// particular, don't reopen the original key alias after checking its target.
func modelLaunchPaths(dir string, keys []string) (string, []string, error) {
	bundle, err := canonicalAbsPath(dir)
	if err != nil {
		return "", nil, err
	}
	trustedPaths := make([]string, 0, len(keys))
	for _, key := range keys {
		resolved, err := canonicalAbsPath(key)
		if err != nil {
			return "", nil, fmt.Errorf("trusted model key: %w", err)
		}
		rel, err := filepath.Rel(bundle, resolved)
		if err != nil {
			return "", nil, err
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", nil, fmt.Errorf("trusted model key must be outside the staged directory: %s", key)
		}
		trustedPaths = append(trustedPaths, resolved)
	}
	return bundle, trustedPaths, nil
}
