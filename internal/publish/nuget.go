package publish

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/xmltree"
)

const (
	nugetPackageExtension = ".nupkg"
	nugetSymbolExtension  = ".snupkg"
	maxNuGetPackageBytes  = 1 << 30
	maxNuspecBytes        = 1 << 20
)

var nugetFilename = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*\.nupkg$`)

func hasExtension(path string, extension string) bool {
	return strings.EqualFold(filepath.Ext(path), extension)
}

// selectNuGetPackages returns the .nupkg files to publish, or nil when the
// command names no .NET package. dotnet pack puts a symbol package next to each
// package, so a pattern often matches both; PackageMaze takes no symbol
// packages.
func selectNuGetPackages(paths []string, reporter io.Writer) ([]string, error) {
	var packages, symbols []string
	for _, path := range paths {
		switch {
		case hasExtension(path, nugetPackageExtension):
			packages = append(packages, path)
		case hasExtension(path, nugetSymbolExtension):
			symbols = append(symbols, path)
		}
	}
	switch {
	case len(packages) == 0 && len(symbols) == 0:
		return nil, nil
	case len(packages) == 0:
		return nil, fmt.Errorf("PackageMaze does not take symbol packages (%s), and the command names no %s file", servertext.Line(filepath.Base(symbols[0])), nugetPackageExtension)
	case len(packages)+len(symbols) != len(paths):
		return nil, fmt.Errorf("%s files cannot be published together with other files; a Feed serves one Artifact Protocol", nugetPackageExtension)
	}
	for _, path := range symbols {
		if _, err := fmt.Fprintf(reporter, "Skipping %s: PackageMaze does not take symbol packages\n", servertext.Line(filepath.Base(path))); err != nil {
			return nil, err
		}
	}
	return packages, nil
}

// nugetFacts checks every package before the first one is sent, so a mistake in
// the last file cannot leave the others already published.
func nugetFacts(paths []string) ([]ArtifactFact, error) {
	type identity struct{ id, version string }
	identities := make([]identity, 0, len(paths))
	seen := map[string]string{}
	for _, path := range paths {
		name := servertext.Line(filepath.Base(path))
		if !nugetFilename.MatchString(filepath.Base(path)) {
			return nil, fmt.Errorf("%s: a .NET package file name must end in %s, start with a letter, a digit, or _, and have only letters, digits, and . _ + - in it", name, nugetPackageExtension)
		}
		id, version, err := readNuGetIdentity(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		key := strings.ToLower(id) + "@" + normalizedNuGetVersion(version)
		if other, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("%s and %s are both %s %s; publish one of them", other, name, servertext.Line(id), servertext.Line(version))
		}
		seen[key] = name
		identities = append(identities, identity{id: id, version: version})
	}
	facts, err := fileFacts(paths)
	if err != nil {
		return nil, err
	}
	for index := range facts {
		facts[index].PackageName = identities[index].id
		facts[index].PackageVersion = identities[index].version
	}
	return facts, nil
}

func checkNuGetPackageSize(size int64) error {
	if size > maxNuGetPackageBytes {
		return fmt.Errorf("it has %d bytes, and PackageMaze takes .NET packages up to 1 GiB", size)
	}
	return nil
}

// readNuGetIdentity reads the ID and version as their author wrote them. The
// file name cannot tell them apart when the ID ends in a number.
func readNuGetIdentity(path string) (string, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	if info.IsDir() {
		return "", "", errors.New("it is a directory")
	}
	if err := checkNuGetPackageSize(info.Size()); err != nil {
		return "", "", err
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		return "", "", fmt.Errorf("it is not a readable .NET package: %w", err)
	}
	defer archive.Close()
	var manifests []*zip.File
	for _, entry := range archive.File {
		if !strings.ContainsAny(entry.Name, `/\`) && hasExtension(entry.Name, ".nuspec") {
			manifests = append(manifests, entry)
		}
	}
	if len(manifests) != 1 {
		return "", "", fmt.Errorf("a .NET package has one .nuspec file at its root, and this one has %d", len(manifests))
	}
	reader, err := manifests[0].Open()
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec cannot be read: %w", err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, maxNuspecBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec cannot be read: %w", err)
	}
	if len(content) > maxNuspecBytes {
		return "", "", errors.New("its .nuspec is larger than 1 MiB")
	}
	root, err := xmltree.Parse(content)
	if err != nil {
		return "", "", fmt.Errorf("its .nuspec is not valid XML: %w", err)
	}
	var id, version string
	if node := root.Child("metadata").Child("id"); node != nil {
		id = strings.TrimSpace(node.Text)
	}
	if node := root.Child("metadata").Child("version"); node != nil {
		version = strings.TrimSpace(node.Text)
	}
	if id == "" || version == "" {
		return "", "", errors.New("its .nuspec does not state both an ID and a version")
	}
	return id, version, nil
}

// normalizedNuGetVersion is the form NuGet compares versions in: 1.0, 1.0.0,
// 1.0.0.0, and 1.0.0+build are one version.
func normalizedNuGetVersion(version string) string {
	version, _, _ = strings.Cut(strings.ToLower(version), "+")
	numbers, prerelease, hasPrerelease := strings.Cut(version, "-")
	parts := strings.Split(numbers, ".")
	for index, part := range parts {
		if parts[index] = strings.TrimLeft(part, "0"); parts[index] == "" {
			parts[index] = "0"
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	normalized := strings.Join(parts, ".")
	if hasPrerelease {
		normalized += "-" + prerelease
	}
	return normalized
}

// nugetBatches gives each package a Publish Session of its own, because a
// session for a .NET Feed holds one package.
func nugetBatches(paths []string, facts []ArtifactFact) []batch {
	batches := make([]batch, 0, len(facts))
	for index, fact := range facts {
		batches = append(batches, batch{
			facts:    facts[index : index+1],
			paths:    paths[index : index+1],
			releases: []release{{label: fact.Filename, files: []int{0}}},
		})
	}
	return batches
}
