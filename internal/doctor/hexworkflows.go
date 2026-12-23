package doctor

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/packagemaze/maze-cli/internal/servertext"
)

var (
	mixCommand = regexp.MustCompile(`(?m)(?:^|[\s;&|("'])mix\s`)
	// apiURLAssignment finds a script that exports the Hex API URL itself.
	apiURLAssignment = regexp.MustCompile(`HEX_API(?:_URL)?=`)
	rebar3Command    = regexp.MustCompile(`(?m)(?:^|[\s;&|("'/])rebar3\s`)
)

type hexWorkflows struct {
	reading
	used bool
	// mixKeyUnknown says a job points Mix at a Feed through a mirror variable
	// and sets no public key in its script.
	mixKeyUnknown bool
}

func commandClients(run string) hexClients {
	return hexClients{mix: mixCommand.MatchString(run), rebar3: rebar3Command.MatchString(run)}
}

// readHexWorkflows reads the Hex variables in the env blocks of each workflow
// and the repositories its steps add. project holds the settings of mix.exs,
// which a job's environment overrides, and
// committedFeed is the Feed the repository's own files choose.
func readHexWorkflows(p *project, domain packageClientDomain, project hexSettings, committedFeed *Feed, rebarKeyMissing bool) hexWorkflows {
	var result hexWorkflows
	files, _ := p.matching(path.Join(".github", "workflows"), isWorkflowFile)
	for _, file := range files {
		result.readWorkflow(file, domain, project, committedFeed, rebarKeyMissing)
	}
	return result
}

func workflowHexSettings(source string, env any, scope string) hexSettings {
	variables := asMap(env)
	return hexVariableSettings(source, "hex", func(name string) string { return asString(variables[name]) }, func(name string) string { return name + scope })
}

func (w *hexWorkflows) readWorkflow(file projectFile, domain packageClientDomain, project hexSettings, committedFeed *Feed, rebarKeyMissing bool) {
	workflow := asMap(parseYAML(file.content))
	outer := workflowHexSettings(file.path, workflow["env"], "")
	w.readScope(domain, outer, hexClients{})
	jobs := asMap(workflow["jobs"])
	for _, jobName := range sortedKeys(jobs) {
		job := asMap(jobs[jobName])
		scope := " in job " + jobName
		own := workflowHexSettings(file.path, job["env"], scope)
		w.readScope(domain, own, hexClients{})
		jobSettings := own.over(outer)
		steps := asList(job["steps"])
		var script strings.Builder
		for _, step := range steps {
			script.WriteString(asString(asMap(step)["run"]) + "\n")
		}
		jobScript := script.String()
		exchangeSettled := strings.Contains(jobScript, "oauth-exchange") || apiURLAssignment.MatchString(jobScript) || strings.Contains(jobScript, "api_url")
		for _, value := range steps {
			step := asMap(value)
			run := asString(step["run"])
			clients := commandClients(run)
			stepSettings := workflowHexSettings(file.path, step["env"], scope)
			w.readScope(domain, stepSettings, clients)
			effective := stepSettings.over(jobSettings)
			if clients.mix {
				effective = effective.over(project)
			}
			w.readCommands(file.path, domain, run, scope, jobScript, effective, exchangeSettled)
			if clients.any() {
				w.add(hexRouteChecks(domain, effective, clients, committedFeed, exchangeSettled, rebarKeyMissing)...)
				if clients.mix && trustedMirrorNamesFeed(domain, effective) && !scriptSetsPublicKey(jobScript) {
					w.mixKeyUnknown = true
				}
			}
		}
	}
}

func (w *hexWorkflows) readScope(domain packageClientDomain, settings hexSettings, clients hexClients) {
	if len(settings) == 0 {
		return
	}
	w.used = true
	w.merge(hexSettingReading(domain, settings, clients, true, false, false))
}

// readCommands finds literal keys and repository URLs in a step's script.
func (w *hexWorkflows) readCommands(source string, domain packageClientDomain, run string, scope string, jobScript string, effective hexSettings, exchangeSettled bool) {
	for _, words := range shellCommands(run) {
		for _, word := range words {
			for _, name := range []string{"HEX_API_KEY", "HEX_REPOS_KEY"} {
				value, ok := strings.CutPrefix(word, name+"=")
				if ok && value != "" && !hasShellOrWorkflowExpression(value) {
					w.used = true
					w.add(hexCredentialCheck(source, name+scope, value))
				}
			}
		}
		w.readRepositoryCommand(source, domain, words, scope, jobScript, effective, exchangeSettled)
	}
}

func (w *hexWorkflows) readRepositoryCommand(source string, domain packageClientDomain, words []string, scope string, jobScript string, effective hexSettings, exchangeSettled bool) {
	for len(words) > 0 && strings.Contains(words[0], "=") {
		words = words[1:]
	}
	client, action, command := "", "", ""
	switch {
	case len(words) > 2 && words[0] == "mix" && strings.HasPrefix(words[1], "hex."):
		client, action, words = "mix", strings.TrimPrefix(words[1], "hex."), words[2:]
		command = "mix hex." + action
	case len(words) > 3 && path.Base(words[0]) == "rebar3" && words[1] == "hex":
		client, action, words = "rebar3", words[2], words[3:]
		command = "rebar3 hex " + action
	default:
		return
	}
	w.used = true
	options := map[string]string{}
	var arguments []string
	for index := 0; index < len(words); index++ {
		option, value, joined := strings.Cut(words[index], "=")
		if !strings.HasPrefix(option, "--") {
			arguments = append(arguments, words[index])
			continue
		}
		if !joined && !strings.HasSuffix(option, "oauth-exchange") && index+1 < len(words) && !strings.HasPrefix(words[index+1], "--") {
			index++
			value = words[index]
		}
		options[option] = value
	}
	for _, option := range []string{"--auth-key", "--key"} {
		if value := options[option]; value != "" && !hasShellOrWorkflowExpression(value) {
			w.add(hexCredentialCheck(source, command+" "+option+scope, value))
		}
	}
	if action != "repo" || len(arguments) < 2 || (arguments[0] != "add" && arguments[0] != "set") {
		return
	}
	url, setting := options["--url"], fmt.Sprintf("%s set %s --url", command, arguments[1])
	if arguments[0] == "add" {
		if len(arguments) < 3 {
			return
		}
		url, setting = arguments[2], fmt.Sprintf("%s add %s", command, arguments[1])
	}
	if url == "" || hasShellOrWorkflowExpression(url) {
		return
	}
	name := arguments[1]
	if strings.Contains(name, ":") || hasShellOrWorkflowExpression(name) {
		name = ""
	}
	keyed := scriptSetsPublicKey(jobScript)
	if parent, _, _ := strings.Cut(arguments[1], ":"); client == "rebar3" && parent == hexDefaultRepoName {
		declaration, _ := domain.declaration(source, client, ProtocolHex, setting+scope, url)
		w.declare(declaration)
		if declaration.Feed != nil {
			w.add(rebarIgnoredURLCheck(declaration, arguments[1]))
		}
		return
	}
	feed := w.hexRepository(domain, hexValue{source: source, client: client, setting: setting + scope, raw: url, repository: name}, keyed, true)
	if feed != nil && client == "mix" && arguments[1] == hexDefaultRepoName && options["--auth-key"] != "" && !exchangeSettled {
		w.add(hexExchangeChecks(domain, effective, source, command+" --auth-key"+scope, *feed)...)
	}
	if feed == nil || keyed {
		return
	}
	fix := "Add --fetch-public-key with the Feed's fingerprint."
	if arguments[0] == "set" {
		fix = "Add --public-key with the path of the Feed's public key file; set does not take --fetch-public-key."
	}
	safeSource := servertext.Line(source)
	w.add(check(
		"client_config_incomplete",
		StatusWarning,
		fmt.Sprintf("%s runs %s without a public key for Feed %s, so the client cannot verify the Feed's registry.", safeSource, servertext.Line(setting+scope), feed.Slug()),
		fix+" See "+DocsHexRepositories,
	).at(safeSource).forFeed(*feed))
}

func scriptSetsPublicKey(script string) bool {
	return strings.Contains(script, "--public-key") || strings.Contains(script, "--fetch-public-key")
}

// shellCommands splits a script into commands and words well enough to read
// literal arguments: it honors quotes, backslashes, and comments, and expands
// nothing.
func shellCommands(script string) [][]string {
	var commands [][]string
	var words []string
	var word strings.Builder
	inWord := false
	var quote byte
	endWord := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			commands = append(commands, words)
			words = nil
		}
	}
	for index := 0; index < len(script); index++ {
		character := script[index]
		switch {
		case quote != 0 && character == quote:
			quote = 0
		case character == '\\' && quote != '\'' && index+1 < len(script):
			index++
			if script[index] != '\n' {
				word.WriteByte(script[index])
				inWord = true
			}
		case quote != 0:
			word.WriteByte(character)
		case character == '"' || character == '\'':
			quote = character
			inWord = true
		case character == ' ' || character == '\t' || character == '\r':
			endWord()
		case character == '\n' || character == ';' || character == '&' || character == '|':
			endCommand()
		case character == '#' && !inWord:
			for index+1 < len(script) && script[index+1] != '\n' {
				index++
			}
		default:
			word.WriteByte(character)
			inWord = true
		}
	}
	endCommand()
	return commands
}
