package doctor

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

const (
	maxUmbrellaApps     = 64
	maxListedLockRepos  = 8
	hexDefaultRepoName  = "hexpm"
	hexDynamicCheckName = "hex_dynamic_config"
	hexKeyCheckName     = "hex_public_key"
)

// mixLockRepository matches the repository name near the end of one mix.lock
// entry: the string after the dependency list. Entries older clients wrote
// without one do not match.
var mixLockRepository = regexp.MustCompile(`^\s*"[^"]+":\s*\{:hex,.*\],\s*"([^"]+)"(?:,\s*"[^"]*")?\s*\},?\s*\}?\s*$`)

type hexFiles struct {
	reading
	clients          hexClients
	mixProjects      []hexSettings
	rebarFeed        *Feed
	rebarRouteChecks []Check
	// rebarKeyed says a rebar.config gives hexpm a public key Rebar3 uses, and
	// rebarUnknown that one could not be read in full.
	rebarKeyed   bool
	rebarUnknown bool
}

// readHexFiles reads every mix.exs and rebar.config from the directory up to
// the repository root, and the apps of an umbrella diagnosed from its root. Mix
// applies only the settings of the project it runs in, so each mix.exs stays
// separate.
func readHexFiles(p *project, domain packageClientDomain) hexFiles {
	var files hexFiles
	var dynamic []string
	for depth, dir := range p.dirs {
		if file, outcome := p.read(path.Join(dir, "mix.exs")); outcome == readOK {
			files.clients.mix = true
			project := readMixProject(file)
			dynamic = append(dynamic, project.dynamic...)
			files.mixProjects = append(files.mixProjects, project.settings)
			if depth == 0 && project.appsPath != "" {
				for _, app := range p.umbrellaApps(path.Join(dir, project.appsPath)) {
					child, childOutcome := p.read(path.Join(app, "mix.exs"))
					if childOutcome != readOK {
						continue
					}
					childProject := readMixProject(child)
					dynamic = append(dynamic, childProject.dynamic...)
					files.mixProjects = append(files.mixProjects, childProject.settings)
				}
			}
		} else if outcome == readSkipped {
			files.clients.mix = true
		}
		if file, outcome := p.read(path.Join(dir, "rebar.config")); outcome == readOK {
			files.clients.rebar3 = true
			config := readRebarConfig(file, domain)
			dynamic = append(dynamic, config.dynamic...)
			files.merge(config.reading)
			files.rebarKeyed = files.rebarKeyed || config.hexpmKeyed
			files.rebarUnknown = files.rebarUnknown || len(config.dynamic) > 0
			files.rebarRouteChecks = append(files.rebarRouteChecks, config.routeChecks...)
			if files.rebarFeed == nil {
				files.rebarFeed = config.feed
			}
		} else if outcome == readSkipped {
			files.clients.rebar3, files.rebarUnknown = true, true
		}
		if _, err := fs.Stat(p.fsys, path.Join(dir, "rebar.config.script")); err == nil {
			files.clients.rebar3, files.rebarUnknown = true, true
			dynamic = append(dynamic, fmt.Sprintf("%s is Erlang code that can change rebar.config; it was not run or read.", servertext.Line(path.Join(dir, "rebar.config.script"))))
		}
	}
	var origins []string
	if file, ok := p.nearest("mix.lock"); ok {
		files.clients.mix = true
		origins = append(origins, mixLockSentence(file))
	}
	if p.exists("rebar.lock") {
		files.clients.rebar3 = true
		origins = append(origins, "rebar.lock names no repository.")
	}
	if !files.clients.any() {
		return files
	}
	for _, reason := range dynamic {
		p.notes = append(p.notes, NotChecked{Check: hexDynamicCheckName, Reason: reason})
	}
	if len(origins) > 0 {
		p.notes = append(p.notes, NotChecked{Check: "hex_package_origin", Reason: strings.Join(origins, " ") + " Where a locked package was downloaded from was not determined."})
	}
	p.notes = append(p.notes, NotChecked{Check: "hex_user_config", Reason: "Repositories, public keys, and keys saved by mix hex.repo, mix hex.config, or rebar3 hex repo live in user-level files (~/.hex/hex.config, ~/.config/rebar3/hex.config) and were not read, so a Feed set up only there is not in this report."})
	return files
}

// mainMixSettings are the settings of the nearest project that has any.
func (f hexFiles) mainMixSettings() hexSettings {
	for _, settings := range f.mixProjects {
		if len(settings) > 0 {
			return settings
		}
	}
	return nil
}

// umbrellaApps lists the application directories under an umbrella's apps_path.
func (p *project) umbrellaApps(dir string) []string {
	if !fs.ValidPath(dir) {
		return nil
	}
	entries, err := fs.ReadDir(p.fsys, dir)
	if err != nil {
		return nil
	}
	var apps []string
	for _, entry := range entries {
		if entry.IsDir() {
			apps = append(apps, path.Join(dir, entry.Name()))
		}
	}
	if len(apps) > maxUmbrellaApps {
		p.notes = append(p.notes, NotChecked{Check: "file_count", Reason: fmt.Sprintf("%s holds %d applications; only the first %d were read.", servertext.Line(dir), len(apps), maxUmbrellaApps)})
		apps = apps[:maxUmbrellaApps]
	}
	return apps
}

// mixLockSentence reports the repository names in a lockfile and nothing more.
// The name hexpm stays the same when a mirror setting sends Hex elsewhere, so
// it is evidence for neither hex.pm nor PackageMaze.
func mixLockSentence(file projectFile) string {
	var names []string
	for _, line := range strings.Split(file.content, "\n") {
		if match := mixLockRepository.FindStringSubmatch(strings.TrimRight(line, "\r")); match != nil && !slices.Contains(names, match[1]) {
			names = append(names, match[1])
		}
	}
	safePath := servertext.Line(file.path)
	if len(names) == 0 {
		return fmt.Sprintf("%s names no Hex repository.", safePath)
	}
	slices.Sort(names)
	more := ""
	if len(names) > maxListedLockRepos {
		more = fmt.Sprintf(" and %d more", len(names)-maxListedLockRepos)
		names = names[:maxListedLockRepos]
	}
	for index, name := range names {
		names[index] = servertext.Line(name)
	}
	sentence := fmt.Sprintf("%s names repositories (%s%s), not their URLs.", safePath, strings.Join(names, ", "), more)
	if slices.Contains(names, hexDefaultRepoName) {
		sentence += " A mirror setting keeps the name hexpm."
	}
	return sentence
}
