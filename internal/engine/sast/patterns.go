package sast

import (
	"regexp"
	"strings"
)

type SourcePattern struct {
	Label string
	Re    *regexp.Regexp
}

type SinkPattern struct {
	Name     string
	RuleID   string
	Category string
	Lang     string
	Re       *regexp.Regexp
	Mode     string // "call" (regex ends at '(') or "rest" (rest of line after match)
}

var sourcePatterns = map[string][]SourcePattern{
	"python": {
		{"request", regexp.MustCompile(`\brequest\s*\.\s*(?:args|form|json|values|data|files|get_json\s*\(|GET|POST|cookies|headers|query_params|view_args|body|raw)\b`)},
		{"flask.request", regexp.MustCompile(`\bflask\.request\b`)},
		{"sys.argv", regexp.MustCompile(`\bsys\.argv\b`)},
		{"os.environ", regexp.MustCompile(`\bos\.environ\b`)},
		{"input", regexp.MustCompile(`\binput\s*\(`)},
	},
	"javascript": {
		{"req", regexp.MustCompile(`\breq\s*\.\s*(?:query|body|params|cookies|headers|signedCookies)\b`)},
		{"request", regexp.MustCompile(`\brequest\s*\.\s*(?:query|body|params|cookies|headers)\b`)},
		{"location", regexp.MustCompile(`\b(?:window\.)?(?:document\.)?location\s*(?:\.\s*(?:search|hash|href|pathname)|\b)`)},
		{"URLSearchParams", regexp.MustCompile(`\bURLSearchParams\b`)},
		{"process.argv", regexp.MustCompile(`\bprocess\.argv\b`)},
	},
	"php": {
		{"superglobal", regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`)},
		{"php://input", regexp.MustCompile(`php://input`)},
	},
	"java": {
		{"request", regexp.MustCompile(`\brequest\s*\.\s*(?:getParameter|getParameterValues|getHeader|getQueryString|getInputStream|getReader|getCookies|getPathInfo)\s*\(`)},
		{"spring param", regexp.MustCompile(`@(?:RequestParam|PathVariable|RequestBody|RequestHeader)\b`)},
	},
	"go": {
		{"r", regexp.MustCompile(`\br\s*\.\s*(?:URL\.Query\s*\(\)|FormValue\s*\(|PostFormValue\s*\(|Form\b|Header\.Get\s*\(|Body\b|PathValue\s*\()`)},
		{"gin", regexp.MustCompile(`\bc\s*\.\s*(?:Query|Param|PostForm|Bind|ShouldBind|GetHeader)\w*\s*\(`)},
		{"req", regexp.MustCompile(`\breq\s*\.\s*(?:URL\.Query\s*\(\)|FormValue\s*\(|Body\b|Header\.Get\s*\()`)},
	},
	"ruby": {
		{"params", regexp.MustCompile(`\bparams\s*(?:\[|\.fetch\b|\.permit\b)`)},
		{"request", regexp.MustCompile(`\brequest\s*\.\s*(?:params|query_parameters|request_parameters)\b`)},
		{"cookies", regexp.MustCompile(`\bcookies\s*\[`)},
	},
	"csharp": {
		{"Request", regexp.MustCompile(`\bRequest\s*\.\s*(?:Query|Form|QueryString|Body|Headers|Cookies)\b`)},
		{"binding", regexp.MustCompile(`\[(?:FromQuery|FromBody|FromRoute|FromForm|FromHeader)\b`)},
	},
}

var sinkPatterns []SinkPattern

func init() {
	// SQL injection
	call("sql.execute", "SAST-SQLI", "sql_injection", "python", `\b(?:cursor|conn|cxn|db|database|session|engine|connection)\s*\.\s*(?:execute|executemany|raw)\s*\(`)
	call("sql.objects.raw", "SAST-SQLI", "sql_injection", "python", `\b(?:objects\s*\.\s*raw|raw)\s*\(`)
	call("sql.read_sql", "SAST-SQLI", "sql_injection", "python", `\b(?:pd|pandas)\s*\.\s*read_sql(?:_query)?\s*\(`)
	call("sql.query", "SAST-SQLI", "sql_injection", "javascript", `\b(?:db|pool|connection|conn|client|sequelize|knex)\s*\.\s*(?:query|execute|raw)\s*\(`)
	call("sql.knex.raw", "SAST-SQLI", "sql_injection", "javascript", `\bknex\s*\.\s*raw\s*\(`)
	call("sql.php", "SAST-SQLI", "sql_injection", "php", `\b(?:mysqli_query|mysql_query|pg_query|pg_send_query|sqlite_query|oci_parse)\s*\(`)
	call("sql.wpdb", "SAST-SQLI", "sql_injection", "php", `\$wpdb\s*->\s*(?:query|get_results|get_var|get_row)\s*\(`)
	call("sql.method", "SAST-SQLI", "sql_injection", "php", `->\s*(?:query|exec|execute)\s*\(`)
	call("sql.java", "SAST-SQLI", "sql_injection", "java", `\b(?:statement|stmt|sql|connection|conn|entityManager|session|jdbcTemplate)\w*\s*\.\s*(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(`)
	call("sql.jdbcTemplate", "SAST-SQLI", "sql_injection", "java", `\bjdbcTemplate\s*\.\s*(?:query|update|execute)\s*\(`)
	call("sql.go", "SAST-SQLI", "sql_injection", "go", `\b(?:db|tx|conn)\s*\.\s*(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\(`)
	call("sql.go.raw", "SAST-SQLI", "sql_injection", "go", `\b(?:db|tx)\s*\.\s*Raw\s*\(`)
	call("sql.ruby", "SAST-SQLI", "sql_injection", "ruby", `\.\s*(?:execute|exec_query|find_by_sql)\s*\(`)
	call("sql.csharp.cmd", "SAST-SQLI", "sql_injection", "csharp", `\b(?:SqlCommand|OleDbCommand|MySqlCommand|NpgsqlCommand)\s*\(`)
	call("sql.csharp.raw", "SAST-SQLI", "sql_injection", "csharp", `\b(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|FromSqlInterpolated)\s*\(`)
	call("sql.csharp.exec", "SAST-SQLI", "sql_injection", "csharp", `\.\s*(?:ExecuteReader|ExecuteNonQuery|ExecuteScalar)\s*\(`)

	// XSS
	call("xss.render_string", "SAST-XSS", "xss", "python", `\brender_template_string\s*\(`)
	call("xss.markup", "SAST-XSS", "xss", "python", `\bMarkup\s*\(`)
	call("xss.marksafe", "SAST-XSS", "xss", "python", `\bmark_safe\s*\(`)
	call("xss.response", "SAST-XSS", "xss", "python", `\bHttpResponse\s*\(`)
	rest("xss.innerhtml", "SAST-XSS", "xss", "javascript", `\.(?:innerHTML|outerHTML)\s*=`)
	call("xss.docwrite", "SAST-XSS", "xss", "javascript", `\bdocument\s*\.\s*write(?:ln)?\s*\(`)
	call("xss.insertAdjacent", "SAST-XSS", "xss", "javascript", `\.\s*insertAdjacentHTML\s*\(`)
	call("xss.send", "SAST-XSS", "xss", "javascript", `\b(?:res|response)\s*\.\s*(?:send|write)\s*\(`)
	rest("xss.echo", "SAST-XSS", "xss", "php", `\becho\b`)
	rest("xss.print", "SAST-XSS", "xss", "php", `\bprint\s+`)
	call("xss.printf", "SAST-XSS", "xss", "php", `\bprintf\s*\(`)
	call("xss.printr", "SAST-XSS", "xss", "php", `\bprint_r\s*\(`)
	call("xss.die", "SAST-XSS", "xss", "php", `\bdie\s*\(`)
	call("xss.writer", "SAST-XSS", "xss", "java", `\.getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write)\s*\(`)
	call("xss.out", "SAST-XSS", "xss", "java", `\bout\s*\.\s*(?:print|println|write)\s*\(`)
	call("xss.fmt", "SAST-XSS", "xss", "go", `\bfmt\s*\.\s*(?:Fprintf|Fprint|Fprintln)\s*\(`)
	call("xss.html", "SAST-XSS", "xss", "go", `\btemplate\s*\.\s*HTML\s*\(`)
	call("xss.write", "SAST-XSS", "xss", "go", `\bw\s*\.\s*Write\s*\(`)
	call("xss.raw", "SAST-XSS", "xss", "ruby", `\braw\s*\(`)
	call("xss.javaraw", "SAST-XSS", "xss", "csharp", `\bHtml\s*\.\s*Raw\s*\(`)
	call("xss.csharp.write", "SAST-XSS", "xss", "csharp", `\bResponse\s*\.\s*Write\s*\(`)

	// SSRF
	call("ssrf.python", "SAST-SSRF", "ssrf", "python", `\b(?:requests|session|httpx|client)\s*\.\s*(?:get|post|put|delete|patch|head|request)\s*\(`)
	call("ssrf.urlopen", "SAST-SSRF", "ssrf", "python", `\b(?:urllib\.request\.)?urlopen\s*\(`)
	call("ssrf.request", "SAST-SSRF", "ssrf", "python", `\b(?:urllib\.request\.)?Request\s*\(`)
	call("ssrf.js", "SAST-SSRF", "ssrf", "javascript", `\b(?:axios|http|https|got|superagent)\s*\.\s*(?:get|post|put|delete|patch|request|head)\s*\(`)
	call("ssrf.axios", "SAST-SSRF", "ssrf", "javascript", `\baxios\s*\(`)
	call("ssrf.fetch", "SAST-SSRF", "ssrf", "javascript", `\bfetch\s*\(`)
	call("ssrf.curl_init", "SAST-SSRF", "ssrf", "php", `\bcurl_init\s*\(`)
	call("ssrf.curl_setopt", "SAST-SSRF", "ssrf", "php", `\bcurl_setopt\s*\(`)
	call("ssrf.fsockopen", "SAST-SSRF", "ssrf", "php", `\bfsockopen\s*\(`)
	call("ssrf.php.client", "SAST-SSRF", "ssrf", "php", `->\s*(?:get|post|request)\s*\(`)
	call("ssrf.java.url", "SAST-SSRF", "ssrf", "java", `\bnew\s+URL\s*\(`)
	call("ssrf.java.rest", "SAST-SSRF", "ssrf", "java", `\b(?:restTemplate|httpClient|webClient)\s*\.\s*(?:getForObject|getForEntity|postForObject|postForEntity|exchange|send|retrieve)\s*\(`)
	call("ssrf.java.open", "SAST-SSRF", "ssrf", "java", `\.\s*openConnection\s*\(`)
	call("ssrf.go", "SAST-SSRF", "ssrf", "go", `\bhttp\s*\.\s*(?:Get|Post|Head|NewRequest|NewRequestWithContext)\s*\(`)
	call("ssrf.go.client", "SAST-SSRF", "ssrf", "go", `\b(?:client|httpClient)\s*\.\s*(?:Get|Post|Do)\s*\(`)
	call("ssrf.ruby", "SAST-SSRF", "ssrf", "ruby", `\bNet::HTTP\s*\.\s*(?:get|post|start|get_response)\s*\(`)
	call("ssrf.ruby.open", "SAST-SSRF", "ssrf", "ruby", `\bURI\.open\s*\(`)
	call("ssrf.ruby.rest", "SAST-SSRF", "ssrf", "ruby", `\bRestClient\s*\.\s*(?:get|post|put|delete)\s*\(`)
	call("ssrf.csharp", "SAST-SSRF", "ssrf", "csharp", `\b(?:httpClient|client)\s*\.\s*(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync)\s*\(`)
	call("ssrf.csharp.webclient", "SAST-SSRF", "ssrf", "csharp", `\bWebClient\s*\(\s*\)\s*\.\s*(?:DownloadString|DownloadData)\s*\(`)

	// Command injection
	call("cmd.os", "SAST-CMDI", "command_injection", "python", `\bos\s*\.\s*(?:system|popen)\s*\(`)
	call("cmd.subprocess", "SAST-CMDI", "command_injection", "python", `\bsubprocess\s*\.\s*(?:run|call|check_output|check_call|Popen)\s*\(`)
	call("cmd.commands", "SAST-CMDI", "command_injection", "python", `\bcommands\s*\.\s*getoutput\s*\(`)
	call("cmd.js", "SAST-CMDI", "command_injection", "javascript", `(?:^|[^.\w])(?:child_process\s*\.\s*)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(`)
	call("cmd.php", "SAST-CMDI", "command_injection", "php", `\b(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(`)
	call("cmd.java.runtime", "SAST-CMDI", "command_injection", "java", `\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(`)
	call("cmd.java.builder", "SAST-CMDI", "command_injection", "java", `\b(?:new\s+)?ProcessBuilder\s*\(`)
	call("cmd.go", "SAST-CMDI", "command_injection", "go", `\bexec\s*\.\s*Command(?:Context)?\s*\(`)
	call("cmd.go.syscall", "SAST-CMDI", "command_injection", "go", `\bsyscall\s*\.\s*Exec\s*\(`)
	call("cmd.ruby", "SAST-CMDI", "command_injection", "ruby", `\b(?:system|exec|spawn)\s*\(`)
	call("cmd.ruby.open3", "SAST-CMDI", "command_injection", "ruby", `\bOpen3\s*\.\s*(?:capture2|capture3|popen3|popen2)\s*\(`)
	call("cmd.ruby.io", "SAST-CMDI", "command_injection", "ruby", `\b(?:IO\.popen|Kernel\.system)\s*\(`)
	call("cmd.csharp", "SAST-CMDI", "command_injection", "csharp", `\bProcess\s*\.\s*Start\s*\(`)
	call("cmd.csharp.info", "SAST-CMDI", "command_injection", "csharp", `\bnew\s+ProcessStartInfo\s*\(`)

	// Path traversal
	call("path.python", "SAST-PATH", "path_traversal", "python", `\b(?:open|send_file|send_from_directory)\s*\(`)
	call("path.python.os", "SAST-PATH", "path_traversal", "python", `\bos\s*\.\s*(?:remove|unlink)\s*\(`)
	call("path.python.shutil", "SAST-PATH", "path_traversal", "python", `\bshutil\s*\.\s*(?:copy|copyfile|move|rmtree)\s*\(`)
	call("path.js", "SAST-PATH", "path_traversal", "javascript", `\b(?:fs|fse|fsPromises)\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|open|openSync|readdir|readdirSync)\s*\(`)
	call("path.js.send", "SAST-PATH", "path_traversal", "javascript", `\b(?:res|response)\s*\.\s*(?:sendFile|download|attachment)\s*\(`)
	call("path.php", "SAST-PATH", "path_traversal", "php", `\b(?:fopen|file_get_contents|readfile|file|unlink|copy|rename)\s*\(`)
	call("path.java", "SAST-PATH", "path_traversal", "java", `\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\(`)
	call("path.java.paths", "SAST-PATH", "path_traversal", "java", `\bPaths\s*\.\s*get\s*\(`)
	call("path.java.files", "SAST-PATH", "path_traversal", "java", `\bFiles\s*\.\s*(?:readAllBytes|readString|readAllLines|write|delete|newInputStream|newOutputStream)\s*\(`)
	call("path.java.res", "SAST-PATH", "path_traversal", "java", `\.\s*getResourceAsStream\s*\(`)
	call("path.go", "SAST-PATH", "path_traversal", "go", `\b(?:os|ioutil)\s*\.\s*(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll)\s*\(`)
	call("path.go.http", "SAST-PATH", "path_traversal", "go", `\b(?:http\.ServeFile|c\.File|ctx\.File)\s*\(`)
	call("path.ruby", "SAST-PATH", "path_traversal", "ruby", `\bFile\s*\.\s*(?:read|open|write|delete|unlink|readlines)\s*\(`)
	call("path.ruby.io", "SAST-PATH", "path_traversal", "ruby", `\bIO\s*\.\s*read\s*\(`)
	call("path.ruby.send", "SAST-PATH", "path_traversal", "ruby", `\b(?:send_file|FileUtils\s*\.\s*(?:cp|rm|mv|rm_rf))\s*\(`)
	call("path.csharp", "SAST-PATH", "path_traversal", "csharp", `\bFile\s*\.\s*(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Open|Delete)\s*\(`)
	call("path.csharp.stream", "SAST-PATH", "path_traversal", "csharp", `\bnew\s+FileStream\s*\(`)
	call("path.csharp.dir", "SAST-PATH", "path_traversal", "csharp", `\bDirectory\s*\.\s*(?:GetFiles|Delete)\s*\(`)

	// LFI
	rest("lfi.php", "SAST-LFI", "lfi", "php", `\b(?:include|include_once|require|require_once)\b`)
	call("lfi.js.require", "SAST-LFI", "lfi", "javascript", `\brequire\s*\(`)
	rest("lfi.ruby.render", "SAST-LFI", "lfi", "ruby", `\brender\s+(?:file|template):`)
	call("lfi.python.import", "SAST-LFI", "lfi", "python", `\b(?:importlib\s*\.\s*import_module|__import__)\s*\(`)

	// XXE
	call("xxe.python", "SAST-XXE", "xxe", "python", `\betree\s*\.\s*(?:parse|fromstring)\s*\(`)
	call("xxe.python.stdlib", "SAST-XXE", "xxe", "python", `\b(?:minidom|ElementTree)\s*\.\s*(?:parse|fromstring)\s*\(`)
	call("xxe.js", "SAST-XXE", "xxe", "javascript", `\b(?:libxmljs|libxmljs2)\s*\.\s*parseXml(?:Sync)?\s*\(`)
	call("xxe.js.xml2js", "SAST-XXE", "xxe", "javascript", `\bxml2js\s*\.\s*parseString\s*\(`)
	call("xxe.php", "SAST-XXE", "xxe", "php", `\bsimplexml_load_string\s*\(`)
	call("xxe.php.loadxml", "SAST-XXE", "xxe", "php", `->\s*loadXML\s*\(`)
	call("xxe.java.parse", "SAST-XXE", "xxe", "java", `\b(?:builder|parser|xmlReader|documentBuilder)\s*\.\s*parse\s*\(`)
	call("xxe.java.sax", "SAST-XXE", "xxe", "java", `\bnew\s+SAXBuilder\s*\(`)
	call("xxe.ruby", "SAST-XXE", "xxe", "ruby", `\bNokogiri::XML\s*\(`)

	// Insecure deserialization
	call("deser.pickle", "SAST-DESER", "insecure_deserialization", "python", `\b(?:pickle|cPickle|dill|cloudpickle)\s*\.\s*loads?\s*\(`)
	call("deser.marshal", "SAST-DESER", "insecure_deserialization", "python", `\bmarshal\s*\.\s*loads?\s*\(`)
	call("deser.yaml", "SAST-DESER", "insecure_deserialization", "python", `\byaml\s*\.\s*load\s*\(`)
	call("deser.jsonpickle", "SAST-DESER", "insecure_deserialization", "python", `\bjsonpickle\s*\.\s*decode\s*\(`)
	call("deser.js.serialize", "SAST-DESER", "insecure_deserialization", "javascript", `\bserialize\s*\.\s*unserialize\s*\(`)
	call("deser.js.unserialize", "SAST-DESER", "insecure_deserialization", "javascript", `\bunserialize\s*\(`)
	call("deser.js.eval", "SAST-DESER", "insecure_deserialization", "javascript", `\beval\s*\(`)
	call("deser.js.vm", "SAST-DESER", "insecure_deserialization", "javascript", `\bvm\s*\.\s*runInNewContext\s*\(`)
	call("deser.php.unserialize", "SAST-DESER", "insecure_deserialization", "php", `\bunserialize\s*\(`)
	call("deser.php.eval", "SAST-DESER", "insecure_deserialization", "php", `\beval\s*\(`)
	call("deser.java.readObject", "SAST-DESER", "insecure_deserialization", "java", `\.\s*readObject\s*\(`)
	call("deser.java.stream", "SAST-DESER", "insecure_deserialization", "java", `\bnew\s+ObjectInputStream\s*\(`)
	call("deser.java.xml", "SAST-DESER", "insecure_deserialization", "java", `\bnew\s+XMLDecoder\s*\(`)
	call("deser.ruby.marshal", "SAST-DESER", "insecure_deserialization", "ruby", `\bMarshal\s*\.\s*load\s*\(`)
	call("deser.ruby.yaml", "SAST-DESER", "insecure_deserialization", "ruby", `\bYAML\s*\.\s*load\s*\(`)
	call("deser.csharp", "SAST-DESER", "insecure_deserialization", "csharp", `\.\s*Deserialize\s*\(`)
	call("deser.csharp.formatter", "SAST-DESER", "insecure_deserialization", "csharp", `\bBinaryFormatter\s*\(`)

	// Open redirect
	call("redir.python", "SAST-REDIRECT", "open_redirect", "python", `\b(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect)\s*\(`)
	call("redir.js", "SAST-REDIRECT", "open_redirect", "javascript", `\b(?:res|response)\s*\.\s*redirect\s*\(`)
	rest("redir.js.location", "SAST-REDIRECT", "open_redirect", "javascript", `\b(?:res|response)\s*\.\s*location\s*=`)
	rest("redir.js.window", "SAST-REDIRECT", "open_redirect", "javascript", `\b(?:window\.)?location(?:\.href)?\s*=`)
	call("redir.php", "SAST-REDIRECT", "open_redirect", "php", `\b(?:header|wp_redirect)\s*\(`)
	call("redir.java", "SAST-REDIRECT", "open_redirect", "java", `\b(?:sendRedirect|redirect)\s*\(`)
	call("redir.go", "SAST-REDIRECT", "open_redirect", "go", `\bhttp\s*\.\s*Redirect\s*\(`)
	call("redir.ruby", "SAST-REDIRECT", "open_redirect", "ruby", `\bredirect_to\s*\(`)
	call("redir.csharp", "SAST-REDIRECT", "open_redirect", "csharp", `\bRedirect\s*\(`)

	// Prototype pollution
	call("proto.lodash", "SAST-PROTOTYPE", "prototype_pollution", "javascript", `\b_\s*\.\s*(?:merge|defaultsDeep|set|extend)\s*\(`)
	call("proto.deep", "SAST-PROTOTYPE", "prototype_pollution", "javascript", `\b(?:deepMerge|deepExtend|mergeDeep)\s*\(`)
	call("proto.assign", "SAST-PROTOTYPE", "prototype_pollution", "javascript", `\bObject\s*\.\s*assign\s*\(`)
	call("proto.merge", "SAST-PROTOTYPE", "prototype_pollution", "javascript", `\b(?:lodash\.)?merge\s*\(`)
}

func call(name, ruleID, category, lang, re string) {
	sinkPatterns = append(sinkPatterns, SinkPattern{
		Name: name, RuleID: ruleID, Category: category, Lang: lang,
		Re: regexp.MustCompile(re), Mode: "call",
	})
}

func rest(name, ruleID, category, lang, re string) {
	sinkPatterns = append(sinkPatterns, SinkPattern{
		Name: name, RuleID: ruleID, Category: category, Lang: lang,
		Re: regexp.MustCompile(re), Mode: "rest",
	})
}

func sinksForLang(lang string) []SinkPattern {
	var out []SinkPattern
	for _, p := range sinkPatterns {
		if p.Lang == lang {
			out = append(out, p)
		}
	}
	return out
}

func sourcesForLang(lang string) []SourcePattern {
	return sourcePatterns[lang]
}

// Sanitizer function names per language and category. Calls to these
// functions remove taint for the matching category.
var sanitizerNames = map[string]map[string][]string{
	"python": {
		"sql_injection":            {"int", "float"},
		"command_injection":        {"int", "float", "shlex.quote", "pipes.quote"},
		"xss":                      {"escape", "html.escape", "markupsafe.escape", "bleach.clean", "quote", "url_quote"},
		"path_traversal":           {"int", "os.path.basename", "basename", "secure_filename", "realpath"},
		"lfi":                      {"basename", "secure_filename"},
		"ssrf":                     {"is_valid_url", "validate_url", "is_allowed_host", "allowed_host", "is_safe_url"},
		"open_redirect":            {"url_has_allowed_host_and_scheme", "is_safe_url"},
		"insecure_deserialization": {},
	},
	"javascript": {
		"sql_injection":       {"parseInt", "Number", "int"},
		"command_injection":   {"parseInt", "Number", "shellEscape", "escapeShellArg"},
		"xss":                 {"escapeHtml", "escape", "DOMPurify.sanitize", "sanitizeHtml", "encodeURIComponent", "validator.escape"},
		"path_traversal":      {"path.basename", "basename", "parseInt", "Number"},
		"ssrf":                {"isValidUrl", "validateUrl", "isAllowedHost", "validateHost"},
		"open_redirect":       {"isSafeUrl", "validateRedirect", "isAllowedRedirect"},
		"prototype_pollution": {"sanitizeKeys", "safeMerge"},
	},
	"php": {
		"sql_injection":     {"intval", "floatval"},
		"command_injection": {"intval", "escapeshellarg", "escapeshellcmd"},
		"xss":               {"htmlspecialchars", "htmlentities", "strip_tags", "urlencode"},
		"path_traversal":    {"basename", "intval", "realpath"},
		"lfi":               {"basename"},
		"ssrf":              {"is_valid_url", "validate_url"},
		"open_redirect":     {"is_safe_url"},
	},
	"java": {
		"sql_injection":     {"Integer.parseInt", "Long.parseLong", "Integer.valueOf", "Double.parseDouble"},
		"command_injection": {"Integer.parseInt"},
		"xss":               {"StringEscapeUtils.escapeHtml4", "HtmlUtils.htmlEscape", "encodeForHTML"},
		"path_traversal":    {"Integer.parseInt", "Long.parseLong"},
		"ssrf":              {"isValidUrl", "validateUrl", "isAllowedHost"},
		"open_redirect":     {"isSafeRedirect", "isSafeUrl"},
	},
	"go": {
		"sql_injection":     {"strconv.Atoi", "strconv.ParseInt"},
		"command_injection": {"strconv.Atoi", "strconv.ParseInt"},
		"xss":               {"html.EscapeString", "template.HTMLEscapeString", "url.QueryEscape"},
		"path_traversal":    {"filepath.Base", "strconv.Atoi"},
		"ssrf":              {"isValidURL", "validateURL", "isAllowedHost"},
		"open_redirect":     {"isSafeURL", "isSafeRedirect"},
	},
	"ruby": {
		"sql_injection":     {"Integer", "to_i"},
		"command_injection": {"Shellwords.escape", "Integer"},
		"xss":               {"html_escape", "ERB::Util.html_escape", "CGI.escapeHTML"},
		"path_traversal":    {"File.basename", "basename", "Integer"},
		"ssrf":              {"valid_url?", "allowed_host?"},
		"open_redirect":     {"safe_redirect?"},
	},
	"csharp": {
		"sql_injection":     {"int.Parse", "long.Parse", "int.TryParse"},
		"command_injection": {"int.Parse"},
		"xss":               {"HttpUtility.HtmlEncode", "HtmlEncoder.Default.Encode"},
		"path_traversal":    {"Path.GetFileName", "int.Parse"},
		"ssrf":              {"IsValidUrl", "IsAllowedHost"},
		"open_redirect":     {"IsSafeRedirect", "IsLocalUrl"},
	},
}

var specialSanitizers = map[string][]*regexp.Regexp{
	"insecure_deserialization": {
		regexp.MustCompile(`\bSafeLoader\b`),
		regexp.MustCompile(`\bsafe_load\s*\(`),
	},
	"xxe": {
		regexp.MustCompile(`(?i)resolve_entities\s*=\s*false`),
		regexp.MustCompile(`disallow-doctype-decl`),
		regexp.MustCompile(`no_network\s*=\s*true`),
		regexp.MustCompile(`LIBXML_NONET`),
		regexp.MustCompile(`FEATURE_SECURE_PROCESSING`),
	},
}

// Allowlist validation line: if x in ALLOWED / if x not in [...]
var allowlistCheckRe = regexp.MustCompile(`\bif\s+(?:not\s+)?\$?([A-Za-z_][A-Za-z0-9_]*)\s+(?:not\s+)?in\s+[\[\{(]|\bif\s+[^=]*\.contains\s*\(\s*\$?([A-Za-z_][A-Za-z0-9_]*)`)
var validatesCallRe = regexp.MustCompile(`\b(?:validate|is_valid|isValid|assertValid|sanitize)_?\w*\s*\(\s*\$?([A-Za-z_][A-Za-z0-9_]*)`)

func isSQLPlaceholder(s string) bool {
	if strings.Contains(s, "?") || strings.Contains(s, "$1") {
		return true
	}
	if strings.Contains(s, "%s") || strings.Contains(s, "%d") || strings.Contains(s, "%(") {
		return true
	}
	return false
}

func looksLikeDynamicString(s string) bool {
	return strings.Contains(s, " + ") || strings.Contains(s, "+") ||
		strings.Contains(s, "${") || strings.Contains(s, "#{") ||
		strings.Contains(s, "f\"") || strings.Contains(s, "f'") ||
		strings.Contains(s, ".format(") || strings.Contains(s, "%s") ||
		strings.Contains(s, "%(")
}
