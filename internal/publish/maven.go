package publish

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
	"github.com/packagemaze/maze-cli/internal/xmltree"
)

const (
	maxMavenSessionFiles = 96
	maxMavenFileBytes    = 1 << 30
	maxPOMBytes          = 1 << 20
	maxModuleBytes       = 4 << 20
	maxSignatureBytes    = 64 << 10
	maxChecksumFileBytes = 4096
)

var (
	mavenChecksums = map[string]func() hash.Hash{
		".md5":    md5.New,
		".sha1":   sha1.New,
		".sha256": sha256.New,
		".sha512": sha512.New,
	}
	mavenTimestampedSnapshot = regexp.MustCompile(`(^|-)\d{8}\.\d{6}-\d+$`)
)

// mavenRelease is one groupId:artifactId:version folder. files and checksums
// are slash-separated paths under the repository folder.
type mavenRelease struct {
	group     string
	artifact  string
	version   string
	files     []string
	checksums map[string][]string
}

func (r *mavenRelease) name() string {
	return r.group + ":" + r.artifact
}

func (r *mavenRelease) label() string {
	return r.name() + ":" + r.version
}

// mavenBatches reads a folder with the layout of a Maven repository and plans
// its Publish Sessions. The whole folder is checked first, so a mistake in one
// release cannot leave another already published.
func mavenBatches(folder string, reporter io.Writer) ([]batch, error) {
	// WalkDir does not follow a symbolic link, and the folder itself may be one.
	root, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return nil, err
	}
	releases, err := readMavenRepository(root)
	if err != nil {
		return nil, err
	}
	if len(releases) == 0 {
		return nil, fmt.Errorf("%s has no Maven release in it; maze publishes a folder only when it has the layout of a Maven repository", servertext.Line(folder))
	}
	for _, release := range releases {
		if err := release.check(root); err != nil {
			return nil, fmt.Errorf("%s: %w", servertext.Line(release.label()), err)
		}
	}
	sessions := splitMavenReleases(releases)
	batches := make([]batch, 0, len(sessions))
	files := 0
	for _, session := range sessions {
		var planned batch
		for _, member := range session {
			item := release{label: member.label()}
			for _, file := range member.files {
				fact, err := member.fact(root, file)
				if err != nil {
					return nil, err
				}
				item.files = append(item.files, len(planned.facts))
				planned.facts = append(planned.facts, fact)
				planned.paths = append(planned.paths, filepath.Join(root, filepath.FromSlash(file)))
			}
			planned.releases = append(planned.releases, item)
		}
		files += len(planned.facts)
		batches = append(batches, planned)
	}
	_, err = fmt.Fprintf(reporter, "Publishing %s with %s in %s\n", counted(len(releases), "release"), counted(files, "file"), counted(len(batches), "Publish Session"))
	return batches, err
}

func counted(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

// readMavenRepository groups the files by release. WalkDir visits names in
// lexical order, so the same folder always gives the same plan, which is what
// lets a second run pick up an interrupted Publish Session.
func readMavenRepository(root string) ([]*mavenRelease, error) {
	byFolder := map[string]*mavenRelease{}
	var releases []*mavenRelease
	err := filepath.WalkDir(root, func(location string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, location)
		if err != nil {
			return err
		}
		file := filepath.ToSlash(relative)
		shown := servertext.Line(file)
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link, and maze does not follow links in a Maven repository folder", shown)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", shown)
		}
		name := path.Base(file)
		checksum := path.Ext(name)
		if mavenChecksums[checksum] == nil {
			checksum = ""
		}
		if base := strings.TrimSuffix(name, checksum); base == "maven-metadata.xml" || name == ".DS_Store" {
			return nil
		}
		segments := strings.Split(file, "/")
		if len(segments) < 4 {
			return fmt.Errorf("%s is not in a <group>/<artifact>/<version> folder; maze publishes a folder only when it has the layout of a Maven repository", shown)
		}
		folder := path.Dir(file)
		release, seen := byFolder[folder]
		if !seen {
			count := len(segments)
			release = &mavenRelease{
				group:     strings.Join(segments[:count-3], "."),
				artifact:  segments[count-3],
				version:   segments[count-2],
				checksums: map[string][]string{},
			}
			if isMavenSnapshot(release.version) {
				return fmt.Errorf("%s is a snapshot, and PackageMaze takes releases only", servertext.Line(release.label()))
			}
			byFolder[folder] = release
			releases = append(releases, release)
		}
		if !release.owns(name) {
			return fmt.Errorf("%s does not belong to a release: a file in this folder has to be called %s followed by an extension, or by a classifier and an extension", shown, servertext.Line(release.artifact+"-"+release.version))
		}
		if checksum != "" {
			base := strings.TrimSuffix(file, checksum)
			release.checksums[base] = append(release.checksums[base], checksum)
			return nil
		}
		release.files = append(release.files, file)
		return nil
	})
	return releases, err
}

func isMavenSnapshot(version string) bool {
	upper := strings.ToUpper(version)
	return upper == "SNAPSHOT" || strings.HasSuffix(upper, "-SNAPSHOT") || mavenTimestampedSnapshot.MatchString(version)
}

func (r *mavenRelease) owns(name string) bool {
	rest, ok := strings.CutPrefix(name, r.artifact+"-"+r.version)
	if !ok || len(rest) < 2 {
		return false
	}
	switch rest[0] {
	case '.':
		return true
	case '-':
		dot := strings.IndexByte(rest, '.')
		return dot > 1 && dot < len(rest)-1
	default:
		return false
	}
}

// check refuses what PackageMaze would refuse as a whole, and a POM that names
// another release than its folder does.
func (r *mavenRelease) check(root string) error {
	for base := range r.checksums {
		if !slices.Contains(r.files, base) {
			return fmt.Errorf("there is a checksum for %s, but the file is missing", servertext.Line(path.Base(base)))
		}
	}
	if len(r.files) > maxMavenSessionFiles {
		return fmt.Errorf("it has %d files, and PackageMaze takes releases of up to %d", len(r.files), maxMavenSessionFiles)
	}
	pom := path.Join(path.Dir(r.files[0]), r.artifact+"-"+r.version+".pom")
	if !slices.Contains(r.files, pom) {
		return fmt.Errorf("it has no POM; %s is missing", servertext.Line(path.Base(pom)))
	}
	for _, file := range r.files {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			return err
		}
		if err := checkMavenFileSize(path.Base(file), info.Size()); err != nil {
			return fmt.Errorf("%s: %w", servertext.Line(path.Base(file)), err)
		}
	}
	return r.comparePOM(filepath.Join(root, filepath.FromSlash(pom)))
}

func checkMavenFileSize(name string, size int64) error {
	limit, words := int64(maxMavenFileBytes), "files up to 1 GiB"
	switch path.Ext(name) {
	case ".pom":
		limit, words = maxPOMBytes, "POMs up to 1 MiB"
	case ".module":
		limit, words = maxModuleBytes, ".module files up to 4 MiB"
	case ".asc":
		limit, words = maxSignatureBytes, ".asc signatures up to 64 KiB"
	}
	if size > limit {
		return fmt.Errorf("it has %d bytes, and PackageMaze takes %s", size, words)
	}
	return nil
}

// comparePOM catches a folder given one level too high or too low, which would
// change every groupId. PackageMaze checks the POM itself, so one that maze
// cannot read, or a value with a ${property}, is left to it.
func (r *mavenRelease) comparePOM(location string) error {
	file, err := os.Open(location)
	if err != nil {
		return err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxPOMBytes))
	if err != nil {
		return err
	}
	project, err := xmltree.Parse(content)
	if err != nil || project.Name != "project" {
		return nil
	}
	parent := project.Child("parent")
	for _, value := range []struct {
		element string
		folder  string
		node    *xmltree.Node
	}{
		{"groupId", r.group, firstNode(project.Child("groupId"), parent.Child("groupId"))},
		{"artifactId", r.artifact, project.Child("artifactId")},
		{"version", r.version, firstNode(project.Child("version"), parent.Child("version"))},
	} {
		if value.node == nil {
			continue
		}
		stated := strings.TrimSpace(value.node.Text)
		if stated != "" && stated != value.folder && !strings.Contains(stated, "${") {
			return fmt.Errorf("the POM states the %s %s, but the folder path gives %s; name the folder that holds the first part of the groupId", value.element, servertext.Line(stated), servertext.Line(value.folder))
		}
	}
	return nil
}

func firstNode(nodes ...*xmltree.Node) *xmltree.Node {
	for _, node := range nodes {
		if node != nil {
			return node
		}
	}
	return nil
}

// fact hashes a file once for PackageMaze and for each checksum file next to it.
func (r *mavenRelease) fact(root string, file string) (ArtifactFact, error) {
	location := filepath.Join(root, filepath.FromSlash(file))
	shown := servertext.Line(file)
	source, err := os.Open(location)
	if err != nil {
		return ArtifactFact{}, err
	}
	defer source.Close()
	content := sha256.New()
	writers := []io.Writer{content}
	compared := map[string]hash.Hash{}
	for _, extension := range r.checksums[file] {
		compared[extension] = mavenChecksums[extension]()
		writers = append(writers, compared[extension])
	}
	size, err := io.Copy(io.MultiWriter(writers...), source)
	if err != nil {
		return ArtifactFact{}, fmt.Errorf("hash %s: %w", shown, err)
	}
	for _, extension := range r.checksums[file] {
		stated, err := readChecksum(location+extension, compared[extension].Size())
		if err != nil {
			return ArtifactFact{}, fmt.Errorf("%s%s: %w", shown, extension, err)
		}
		if stated != hex.EncodeToString(compared[extension].Sum(nil)) {
			return ArtifactFact{}, fmt.Errorf("%s does not match its %s checksum, so the file or the checksum is damaged; build the folder again", shown, strings.TrimPrefix(extension, "."))
		}
	}
	return ArtifactFact{
		ContentType:    "application/octet-stream",
		Filename:       path.Base(file),
		PackageName:    r.name(),
		PackageVersion: r.version,
		SHA256:         hex.EncodeToString(content.Sum(nil)),
		SizeBytes:      size,
	}, nil
}

// readChecksum finds the digest in the file. Tools write it alone, or with the
// file name before or after it.
func readChecksum(location string, size int) (string, error) {
	file, err := os.Open(location)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxChecksumFileBytes))
	if err != nil {
		return "", err
	}
	for _, field := range strings.Fields(string(content)) {
		if digest, err := hex.DecodeString(field); err == nil && len(digest) == size {
			return strings.ToLower(field), nil
		}
	}
	return "", errors.New("it holds no checksum of this kind")
}

// splitMavenReleases puts each release into the first Publish Session with room
// for it.
func splitMavenReleases(releases []*mavenRelease) [][]*mavenRelease {
	var sessions [][]*mavenRelease
	var sizes []int
	for _, release := range releases {
		target := slices.IndexFunc(sizes, func(size int) bool { return size+len(release.files) <= maxMavenSessionFiles })
		if target < 0 {
			target = len(sessions)
			sessions = append(sessions, nil)
			sizes = append(sizes, 0)
		}
		sessions[target] = append(sessions[target], release)
		sizes[target] += len(release.files)
	}
	return sessions
}
