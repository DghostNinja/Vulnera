package sca

import (
	"path/filepath"
	"strings"
)

// Top packages used for typosquat comparison. The lists are intentionally
// curated to high-volume ecosystem packages.
var topPackages = map[string][]string{
	"PyPI": {
		"requests", "urllib3", "flask", "django", "numpy", "pandas", "scipy", "pytest",
		"setuptools", "wheel", "pip", "sqlalchemy", "pydantic", "fastapi", "click", "jinja2",
		"boto3", "botocore", "cryptography", "pyyaml", "aiohttp", "celery", "redis", "psycopg2",
		"pillow", "matplotlib", "tensorflow", "torch", "keras", "beautifulsoup4", "lxml", "httpx",
		"starlette", "uvicorn", "gunicorn", "werkzeug", "markupsafe", "itsdangerous", "python-dateutil",
		"six", "certifi", "idna", "charset-normalizer", "packaging", "attrs", "typing-extensions",
		"black", "mypy", "ruff", "flake8", "tox", "coverage", "mock", "paramiko", "pyjwt",
	},
	"npm": {
		"lodash", "react", "react-dom", "express", "axios", "moment", "chalk", "commander",
		"webpack", "typescript", "next", "vue", "angular", "jquery", "underscore", "yargs",
		"debug", "dotenv", "cors", "body-parser", "mongoose", "sequelize", "jsonwebtoken", "bcrypt",
		"helmet", "morgan", "uuid", "zod", "socket.io", "eslint", "prettier", "jest", "mocha",
		"vitest", "vite", "rollup", "esbuild", "babel", "ts-node", "nodemon", "pm2", "winston",
		"pino", "passport", "multer", "cookie-parser", "csurf", "nodemailer", "stripe", "aws-sdk",
	},
	"Go": {
		"github.com/gin-gonic/gin", "github.com/gorilla/mux", "github.com/labstack/echo/v4",
		"github.com/golang-jwt/jwt/v5", "gorm.io/gorm", "github.com/jmoiron/sqlx",
		"github.com/spf13/cobra", "github.com/stretchr/testify", "golang.org/x/crypto",
		"golang.org/x/net", "github.com/redis/go-redis/v9", "github.com/aws/aws-sdk-go-v2",
	},
	"Maven": {
		"org.springframework:spring-core", "org.springframework.boot:spring-boot",
		"org.springframework.boot:spring-boot-starter-web", "com.fasterxml.jackson.core:jackson-databind",
		"org.apache.logging.log4j:log4j-core", "org.apache.struts:struts2-core",
		"org.hibernate:hibernate-core", "junit:junit", "org.junit.jupiter:junit-jupiter",
		"org.slf4j:slf4j-api", "com.google.guava:guava", "org.apache.commons:commons-lang3",
		"commons-collections:commons-collections", "org.apache.tomcat.embed:tomcat-embed-core",
	},
	"RubyGems": {
		"rails", "rack", "rake", "bundler", "sinatra", "nokogiri", "pg", "mysql2", "redis",
		"sidekiq", "rspec", "json", "devise", "puma", "faraday", "aws-sdk", "jwt", "bcrypt",
	},
	"Packagist": {
		"laravel/framework", "symfony/http-foundation", "symfony/console", "guzzlehttp/guzzle",
		"monolog/monolog", "twig/twig", "doctrine/orm", "phpunit/phpunit", "composer/composer",
		"league/flysystem", "nesbot/carbon", "predis/predis",
	},
	"crates.io": {
		"serde", "tokio", "reqwest", "clap", "anyhow", "thiserror", "rand", "log", "regex",
		"hyper", "actix-web", "axum", "diesel", "rand_core", "openssl", "jsonwebtoken",
	},
}

type eolRule struct {
	ecosystem string
	name      string
	minSafe   string
	note      string
}

var eolRules = []eolRule{
	{"PyPI", "flask", "1.0.0", "Flask 0.x is end-of-life and no longer receives security fixes."},
	{"PyPI", "django", "2.2.0", "Django versions before 2.2 LTS are end-of-life."},
	{"PyPI", "sqlalchemy", "1.4.0", "SQLAlchemy versions before 1.4 are end-of-life."},
	{"npm", "express", "4.0.0", "Express 3.x is end-of-life."},
	{"npm", "react", "16.0.0", "React versions before 16 are end-of-life."},
	{"Maven", "org.springframework.boot:spring-boot", "2.3.0", "Spring Boot versions before 2.3 are end-of-life."},
	{"Maven", "org.springframework:spring-core", "5.0.0", "Spring Framework 4.x is end-of-life."},
	{"RubyGems", "rails", "5.0.0", "Rails versions before 5.0 are end-of-life."},
	{"Packagist", "laravel/framework", "8.0.0", "Laravel versions before 8 are end-of-life."},
	{"Packagist", "symfony/http-foundation", "4.4.0", "Symfony before 4.4 is end-of-life."},
}

// TyposquatMatch reports whether name looks like a typo of a top package.
func TyposquatMatch(ecosystem, name string) (matched string, distance int, ok bool) {
	if name == "" {
		return "", 0, false
	}
	top := topPackages[ecosystem]
	// Case-insensitive exact match against top packages is legitimate.
	lowerName := strings.ToLower(name)
	for _, t := range top {
		if strings.ToLower(t) == lowerName {
			return "", 0, false
		}
	}
	if len([]rune(lowerName)) < 4 {
		return "", 0, false
	}
	best := 99
	bestName := ""
	for _, t := range top {
		lt := strings.ToLower(t)
		// For scoped or path-like ecosystem names compare the package base too.
		candidates := []string{lt}
		if idx := strings.LastIndex(lt, "/"); idx >= 0 {
			candidates = append(candidates, lt[idx+1:])
		}
		for _, c := range candidates {
			if len([]rune(c)) < 4 {
				continue
			}
			d := levenshtein(lowerName, c)
			if d < best {
				best = d
				bestName = t
			}
		}
	}
	if best <= 2 {
		return bestName, best, true
	}
	return "", best, false
}

func levenshtein(a, b string) int {
	ar := []rune(a)
	br := []rune(b)
	if len(ar) == 0 {
		return len(br)
	}
	if len(br) == 0 {
		return len(ar)
	}
	prev := make([]int, len(br)+1)
	cur := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		cur[0] = i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(br)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// EOLMatch reports whether the dependency is an end-of-life framework.
func EOLMatch(ecosystem, name, version string) (bool, eolRule) {
	for _, r := range eolRules {
		if !strings.EqualFold(r.ecosystem, ecosystem) {
			continue
		}
		if !strings.EqualFold(r.name, name) {
			continue
		}
		if CompareVersions(version, r.minSafe) < 0 {
			return true, r
		}
	}
	return false, eolRule{}
}

// DependencyConfusion reports indicators for unscoped private-looking package names.
func DependencyConfusion(ecosystem, name string) (bool, string) {
	l := strings.ToLower(name)
	if strings.HasPrefix(l, "@") {
		return false, ""
	}
	prefixes := []string{"internal-", "internal_", "private-", "private_", "corp-", "corp_", "company-", "company_", "acme-", "acme_"}
	for _, p := range prefixes {
		if strings.HasPrefix(l, p) {
			return true, "unscoped private-looking package name can be claimed by an attacker on the public registry"
		}
	}
	if strings.HasSuffix(l, "-internal") || strings.HasSuffix(l, "_internal") {
		return true, "unscoped private-looking package name can be claimed by an attacker on the public registry"
	}
	return false, ""
}

// IsManifestFile reports whether the path is a supported dependency manifest.
func IsManifestFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
		"yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "pom.xml", "build.gradle",
		"build.gradle.kts", "gemfile.lock", "composer.lock", "composer.json", "cargo.lock":
		return true
	}
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}
