package sast

import "vulnera/internal/model"

type Rule struct {
	ID            string
	Category      string
	Title         string
	Severity      string
	CWEs          []string
	OWASP         string
	Description   string
	Impact        string
	Remediation   string
	FixExamples   map[string]string
	References    []string
	Heuristic     bool
	Status        string
	Deterministic bool
}

var ruleList = []*Rule{
	{
		ID: "SAST-SQLI", Category: "sql_injection", Title: "SQL injection",
		Severity: model.SeverityCritical, CWEs: []string{"CWE-89"}, OWASP: "A03:2021 Injection",
		Description: "Untrusted input is concatenated or interpolated into a SQL statement instead of being passed as a bound parameter.",
		Impact:      "An attacker can alter query logic, read or modify arbitrary database rows, and in some configurations execute database commands.",
		Remediation: "Use parameterized queries or an ORM query builder. Pass user input as a separate bound parameter, never as part of the SQL string.",
		FixExamples: map[string]string{
			"python":     "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
			"javascript": "db.query(\"SELECT * FROM users WHERE id = ?\", [userId]);",
			"php":        "$stmt = $pdo->prepare(\"SELECT * FROM users WHERE id = ?\"); $stmt->execute([$id]);",
			"java":       "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\"); ps.setString(1, id);",
			"go":         "row := db.QueryRow(\"SELECT * FROM users WHERE id = $1\", id)",
			"ruby":       "User.where(\"id = ?\", id)",
			"csharp":     "cmd.CommandText = \"SELECT * FROM Users WHERE Id = @id\"; cmd.Parameters.AddWithValue(\"@id\", id);",
		},
		References: []string{"CWE-89", "OWASP A03:2021 Injection"},
	},
	{
		ID: "SAST-XSS", Category: "xss", Title: "Cross-site scripting",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-79"}, OWASP: "A03:2021 Injection",
		Description: "Untrusted input reaches an HTML output sink without output encoding.",
		Impact:      "An attacker can execute script in a victim browser, steal session material, or perform actions as the victim.",
		Remediation: "Use context-aware output encoding. Prefer auto-escaping template engines and avoid writing raw HTML from user input.",
		FixExamples: map[string]string{
			"python":     "return render_template(\"profile.html\", name=name)  # autoescaped",
			"javascript": "element.textContent = value;",
			"php":        "echo htmlspecialchars($value, ENT_QUOTES, 'UTF-8');",
			"java":       "out.print(HtmlUtils.htmlEscape(value));",
			"go":         "template.HTMLEscapeString(value)",
			"ruby":       "ERB::Util.html_escape(value)",
			"csharp":     "HttpUtility.HtmlEncode(value)",
		},
		References: []string{"CWE-79", "OWASP A03:2021 Injection"},
	},
	{
		ID: "SAST-SSRF", Category: "ssrf", Title: "Server-side request forgery",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-918"}, OWASP: "A10:2021 Server-Side Request Forgery",
		Description: "A user-controlled URL or host reaches an outbound HTTP request sink.",
		Impact:      "An attacker can make the server contact internal services or cloud metadata endpoints and read the responses.",
		Remediation: "Validate and allowlist destination hosts, block private and link-local IP ranges, and disable redirects where possible.",
		FixExamples: map[string]string{
			"python":     "if urlparse(url).hostname not in ALLOWED_HOSTS:\n    abort(400)\nresp = requests.get(url, timeout=5)",
			"javascript": "if (!allowedHosts.has(new URL(url).hostname)) throw new Error(\"blocked\");\nawait fetch(url);",
			"php":        "if (!in_array(parse_url($url, PHP_URL_HOST), $allowed, true)) { abort(400); }",
			"java":       "URI uri = URI.create(url);\nif (!ALLOWED.contains(uri.getHost())) throw new IllegalArgumentException();",
			"go":         "if !allowedHosts[u.Hostname()] { return errors.New(\"blocked\") }",
		},
		References: []string{"CWE-918", "OWASP A10:2021"},
	},
	{
		ID: "SAST-CMDI", Category: "command_injection", Title: "OS command injection",
		Severity: model.SeverityCritical, CWEs: []string{"CWE-78"}, OWASP: "A03:2021 Injection",
		Description: "Untrusted input reaches a shell or command execution sink.",
		Impact:      "An attacker can execute arbitrary operating system commands with the privileges of the application.",
		Remediation: "Avoid invoking a shell. Use argument-vector APIs, allowlist inputs, and escape or parse values before use.",
		FixExamples: map[string]string{
			"python":     "subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False, check=True)",
			"javascript": "execFile(\"ping\", [\"-c\", \"1\", host]);",
			"php":        "$out = []; exec(\"ping -c 1 \" . escapeshellarg($host), $out);",
			"java":       "new ProcessBuilder(\"ping\", \"-c\", \"1\", host).start();",
			"go":         "exec.Command(\"ping\", \"-c\", \"1\", host).Run()",
			"ruby":       "system(\"ping\", \"-c\", \"1\", host)",
			"csharp":     "Process.Start(\"ping\", new[] { \"-c\", \"1\", host });",
		},
		References: []string{"CWE-78", "OWASP A03:2021 Injection"},
	},
	{
		ID: "SAST-PATH", Category: "path_traversal", Title: "Path traversal",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-22"}, OWASP: "A01:2021 Broken Access Control",
		Description: "User-controlled input is used to build a filesystem path without normalization or containment checks.",
		Impact:      "An attacker can read, write, or delete files outside the intended directory.",
		Remediation: "Resolve the path and verify it remains inside the intended base directory. Use a basename on single file names.",
		FixExamples: map[string]string{
			"python":     "safe = os.path.basename(name)\npath = os.path.join(BASE_DIR, safe)",
			"javascript": "const safe = path.basename(name);\nconst full = path.join(BASE_DIR, safe);",
			"php":        "$safe = basename($_GET['file']);\n$path = __DIR__ . '/uploads/' . $safe;",
			"java":       "Path base = Paths.get(BASE_DIR).toRealPath();\nPath p = base.resolve(name).normalize();\nif (!p.startsWith(base)) throw new SecurityException();",
			"go":         "safe := filepath.Base(name)\nfull := filepath.Join(baseDir, safe)",
			"ruby":       "safe = File.basename(name)\npath = File.join(BASE_DIR, safe)",
			"csharp":     "var safe = Path.GetFileName(name);\nvar full = Path.Combine(baseDir, safe);",
		},
		References: []string{"CWE-22", "OWASP A01:2021"},
	},
	{
		ID: "SAST-LFI", Category: "lfi", Title: "Local file inclusion",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-98"}, OWASP: "A03:2021 Injection",
		Description: "User-controlled input selects a file that is included or loaded as code.",
		Impact:      "An attacker can include arbitrary local files, execute uploaded code, or read sensitive content.",
		Remediation: "Map user input to a fixed allowlist of files or templates. Never build include paths from request data.",
		FixExamples: map[string]string{
			"php":    "$pages = ['home' => 'home.php', 'about' => 'about.php'];\ninclude $pages[$page] ?? 'home.php';",
			"python": "PAGES = {\"home\": \"home.html\", \"about\": \"about.html\"}\ntemplate = PAGES.get(page, \"home.html\")",
			"ruby":   "PAGES = { \"home\" => \"home.erb\" }\nrender PAGES.fetch(page, \"home.erb\")",
		},
		References: []string{"CWE-98", "OWASP A03:2021"},
	},
	{
		ID: "SAST-XXE", Category: "xxe", Title: "XML external entity injection",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-611"}, OWASP: "A05:2021 Security Misconfiguration",
		Description: "Untrusted XML is parsed with external entity resolution or DTD processing enabled.",
		Impact:      "An attacker can read local files, perform SSRF, or cause denial of service through entity expansion.",
		Remediation: "Disable DTDs and external entities in the XML parser, or use a safe parser configuration.",
		FixExamples: map[string]string{
			"python": "parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)\ntree = etree.parse(source, parser)",
			"java":   "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);",
			"php":    "libxml_disable_entity_loader(true);\n$xml = simplexml_load_string($data, 'SimpleXMLElement', LIBXML_NONET);",
			"go":     "dec := xml.NewDecoder(reader)\ndec.Strict = true",
		},
		References: []string{"CWE-611", "OWASP A05:2021"},
	},
	{
		ID: "SAST-DESER", Category: "insecure_deserialization", Title: "Insecure deserialization",
		Severity: model.SeverityCritical, CWEs: []string{"CWE-502"}, OWASP: "A08:2021 Software and Data Integrity Failures",
		Description: "Untrusted input is passed to a deserialization sink capable of instantiating arbitrary objects or code.",
		Impact:      "An attacker can execute arbitrary code or alter application state during deserialization.",
		Remediation: "Use a data-only format such as JSON with schema validation, or a safe loader that cannot construct arbitrary objects.",
		FixExamples: map[string]string{
			"python":     "data = json.loads(payload)",
			"javascript": "const data = JSON.parse(payload);",
			"php":        "$data = json_decode($payload, true);",
			"java":       "ObjectMapper mapper = new ObjectMapper();\nMyDto dto = mapper.readValue(payload, MyDto.class);",
			"ruby":       "data = JSON.parse(payload)",
			"csharp":     "var dto = JsonSerializer.Deserialize<MyDto>(payload);",
		},
		References: []string{"CWE-502", "OWASP A08:2021"},
	},
	{
		ID: "SAST-REDIRECT", Category: "open_redirect", Title: "Open redirect",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-601"}, OWASP: "A01:2021 Broken Access Control",
		Description: "A user-controlled value is used as a redirect destination without validation.",
		Impact:      "An attacker can craft trusted links that redirect victims to malicious sites for phishing or token theft.",
		Remediation: "Allowlist redirect targets or accept only relative paths and reject values containing a scheme or host.",
		FixExamples: map[string]string{
			"python":     "if not next_url.startswith(\"/\") or next_url.startswith(\"//\"):\n    next_url = \"/\"\nreturn redirect(next_url)",
			"javascript": "if (!/^\\/(?!\\/)/.test(next)) next = \"/\";\nres.redirect(next);",
			"php":        "if (strpos($next, '/') !== 0 || strpos($next, '//') === 0) { $next = '/'; }\nheader('Location: ' . $next);",
			"java":       "if (!next.startsWith(\"/\") || next.startsWith(\"//\")) next = \"/\";\nresponse.sendRedirect(next);",
		},
		References: []string{"CWE-601", "OWASP A01:2021"},
	},
	{
		ID: "SAST-PROTOTYPE", Category: "prototype_pollution", Title: "Prototype pollution",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-1321"}, OWASP: "A08:2021 Software and Data Integrity Failures",
		Description: "User-controlled object keys are merged into an object without blocking __proto__, constructor, or prototype keys.",
		Impact:      "An attacker can modify object prototypes, alter authorization checks, or cause denial of service.",
		Remediation: "Use a safe merge that rejects __proto__, constructor, and prototype keys, or validate allowed keys against a schema.",
		FixExamples: map[string]string{
			"javascript": "const allowed = new Set([\"theme\", \"locale\"]);\nfor (const k of Object.keys(req.body)) {\n  if (allowed.has(k)) target[k] = req.body[k];\n}",
		},
		References: []string{"CWE-1321", "OWASP A08:2021"},
	},
	{
		ID: "SAST-JWT", Category: "insecure_jwt", Title: "JWT signature verification disabled",
		Severity: model.SeverityCritical, CWEs: []string{"CWE-347"}, OWASP: "A02:2021 Cryptographic Failures",
		Description: "JWT decoding is configured to skip signature verification or accept the none algorithm.",
		Impact:      "An attacker can forge tokens with arbitrary claims and impersonate any user.",
		Remediation: "Always verify the signature with an expected algorithm and key. Never accept the none algorithm.",
		FixExamples: map[string]string{
			"python":     "jwt.decode(token, key, algorithms=[\"RS256\"], options={\"verify_signature\": True})",
			"javascript": "jwt.verify(token, publicKey, { algorithms: [\"RS256\"] });",
			"java":       "Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);",
			"go":         "token, err := jwt.Parse(tokenString, keyFunc, jwt.WithValidMethods([]string{\"RS256\"}))",
		},
		References: []string{"CWE-347", "OWASP A02:2021"},
		Heuristic:  true, Deterministic: true, Status: model.StatusConfirmed,
	},
	{
		ID: "SAST-MASS-ASSIGN", Category: "mass_assignment", Title: "Mass assignment of request data",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-915"}, OWASP: "A01:2021 Broken Access Control",
		Description: "Request body fields are bound directly to a model or object, allowing clients to set privileged fields.",
		Impact:      "An attacker can change fields that should not be user-controlled, such as role, is_admin, balance, or owner.",
		Remediation: "Bind request data to an explicit allowlist of fields or a dedicated input schema.",
		FixExamples: map[string]string{
			"python":     "data = request.get_json() or {}\nuser = User(email=data.get(\"email\"), name=data.get(\"name\"))",
			"javascript": "const { email, name } = req.body;\nconst user = new User({ email, name });",
			"php":        "$data = $request->only(['name', 'email']);\n$user->fill($data);",
			"java":       "UserDto dto = mapper.convertValue(body, UserDto.class);\nuser.setName(dto.getName());",
			"ruby":       "User.create(params.require(:user).permit(:name, :email))",
			"csharp":     "var input = new UserInput { Name = dto.Name, Email = dto.Email };",
		},
		References: []string{"CWE-915", "OWASP A01:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-IDOR", Category: "idor", Title: "Insecure direct object reference",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-639"}, OWASP: "A01:2021 Broken Access Control",
		Description: "An object is fetched by an identifier from the request without checking that it belongs to the current user or tenant.",
		Impact:      "An attacker can read or modify records owned by other users by changing the identifier.",
		Remediation: "Scope every lookup to the authenticated user or tenant, for example WHERE id = ? AND user_id = ?.",
		FixExamples: map[string]string{
			"python":     "order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()",
			"javascript": "const order = await Order.findOne({ _id: id, userId: req.user.id });",
			"php":        "$order = Order::where('id', $id)->where('user_id', $user->id)->first();",
			"java":       "Order order = orderRepo.findByIdAndOwnerId(id, currentUserId);",
			"go":         "row := db.QueryRow(\"SELECT * FROM orders WHERE id = $1 AND user_id = $2\", id, userID)",
			"ruby":       "Order.where(id: params[:id], user_id: current_user.id).first!",
			"csharp":     "var order = _db.Orders.FirstOrDefault(o => o.Id == id && o.UserId == currentUser.Id);",
		},
		References: []string{"CWE-639", "OWASP A01:2021"},
		Heuristic:  true, Status: model.StatusNeedsInvestigation,
	},
	{
		ID: "SAST-MISSING-AUTH", Category: "broken_auth", Title: "Missing authentication on sensitive route",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-306"}, OWASP: "A07:2021 Identification and Authentication Failures",
		Description: "A route handler that touches data or performs sensitive actions has no visible authentication check.",
		Impact:      "Unauthenticated users may read or modify sensitive data or perform privileged actions.",
		Remediation: "Require authentication middleware or a decorator on the route and enforce authorization for the specific action.",
		FixExamples: map[string]string{
			"python":     "@app.route(\"/admin/users\")\n@login_required\ndef admin_users():\n    ...",
			"javascript": "app.get(\"/admin/users\", requireAuth, adminOnly, (req, res) => { ... });",
			"php":        "Route::get('/admin/users', [AdminController::class, 'index'])->middleware('auth');",
			"java":       "@PreAuthorize(\"hasRole('ADMIN')\")\n@GetMapping(\"/admin/users\")\npublic List<User> users() { ... }",
			"go":         "mux.Handle(\"/admin/users\", requireAuth(http.HandlerFunc(adminUsers)))",
		},
		References: []string{"CWE-306", "OWASP A07:2021"},
		Heuristic:  true, Status: model.StatusNeedsInvestigation,
	},
	{
		ID: "SAST-AUTH-BYPASS", Category: "auth_bypass", Title: "Client-controlled authorization decision",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-287"}, OWASP: "A01:2021 Broken Access Control",
		Description: "An authorization flag or role is read from request data and trusted by the application.",
		Impact:      "An attacker can set the flag in the request to bypass authorization checks or gain admin privileges.",
		Remediation: "Derive roles and authorization decisions exclusively from the authenticated server-side session or token claims.",
		FixExamples: map[string]string{
			"python":     "is_admin = current_user.is_admin  # from server-side session",
			"javascript": "const isAdmin = req.user.role === \"admin\";",
			"php":        "$isAdmin = $user->hasRole('admin');",
			"java":       "boolean isAdmin = SecurityContextHolder.getContext().getAuthentication().getAuthorities().contains(ADMIN);",
		},
		References: []string{"CWE-287", "OWASP A01:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-PRIVESC", Category: "privilege_escalation", Title: "Privilege field assigned from request",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-269"}, OWASP: "A01:2021 Broken Access Control",
		Description: "A user or session privilege attribute is assigned from request data.",
		Impact:      "An attacker can elevate their own role or permissions by supplying privileged values.",
		Remediation: "Never assign role or privilege flags from request input. Set them only in trusted administrative flows.",
		FixExamples: map[string]string{
			"python":     "user.role = \"user\"  # privileged changes handled by admin-only endpoint",
			"javascript": "user.role = \"user\";",
			"java":       "user.setRole(Role.USER);",
		},
		References: []string{"CWE-269", "OWASP A01:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-PAYMENT", Category: "payment_manipulation", Title: "Payment amount taken from client input",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-840"}, OWASP: "A04:2021 Insecure Design",
		Description: "A price, amount, or quantity from request data is used directly in a payment or order operation.",
		Impact:      "An attacker can alter the charged amount, buy items for free, or manipulate order totals.",
		Remediation: "Look up prices and totals on the server from trusted product data and ignore client-provided amounts.",
		FixExamples: map[string]string{
			"python":     "product = Product.query.get(product_id)\namount = product.price * quantity\ncharge(user, amount)",
			"javascript": "const product = await Product.findById(productId);\nconst amount = product.price * quantity;\nawait charge(user, amount);",
			"php":        "$product = Product::find($productId);\n$amount = $product->price * $quantity;\ncharge($user, $amount);",
			"java":       "BigDecimal amount = product.getPrice().multiply(BigDecimal.valueOf(quantity));\npaymentService.charge(user, amount);",
		},
		References: []string{"CWE-840", "OWASP A04:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-RACE", Category: "race_condition", Title: "Check-then-act race condition",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-362"}, OWASP: "A04:2021 Insecure Design",
		Description: "A resource balance or stock level is checked and later modified without a transaction, lock, or atomic update.",
		Impact:      "Concurrent requests can both pass the check and overspend or over-allocate the resource.",
		Remediation: "Use a database transaction with row locking or an atomic conditional update.",
		FixExamples: map[string]string{
			"python":     "with db.transaction():\n    row = db.execute(\"SELECT balance FROM accounts WHERE id = ? FOR UPDATE\", (id,)).one()\n    if row.balance >= amount:\n        db.execute(\"UPDATE accounts SET balance = balance - ? WHERE id = ?\", (amount, id))",
			"javascript": "await db.transaction(async (tx) => {\n  const acc = await tx.query(\"SELECT balance FROM accounts WHERE id = ? FOR UPDATE\", [id]);\n  if (acc.balance >= amount) await tx.query(\"UPDATE accounts SET balance = balance - ? WHERE id = ?\", [amount, id]);\n});",
			"java":       "@Transactional\npublic void withdraw(Long id, BigDecimal amount) {\n  Account a = repo.findByIdForUpdate(id);\n  if (a.getBalance().compareTo(amount) >= 0) a.setBalance(a.getBalance().subtract(amount));\n}",
			"go":         "tx, _ := db.Begin()\nrow := tx.QueryRow(\"SELECT balance FROM accounts WHERE id = $1 FOR UPDATE\", id)\n// check and update inside tx",
		},
		References: []string{"CWE-362", "OWASP A04:2021"},
		Heuristic:  true, Status: model.StatusNeedsInvestigation,
	},
	{
		ID: "SAST-OTP", Category: "otp_bypass", Title: "Weak OTP verification",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-287"}, OWASP: "A07:2021 Identification and Authentication Failures",
		Description: "One-time codes are compared directly without visible expiry, attempt limiting, or constant-time comparison.",
		Impact:      "An attacker may brute force or replay one-time codes to take over accounts or complete unauthorized actions.",
		Remediation: "Store hashed OTPs with a short expiry and attempt counter, and compare in constant time.",
		FixExamples: map[string]string{
			"python":     "if not otp_record.is_valid() or not hmac.compare_digest(otp_record.hash, hash_otp(code)):\n    abort(400)",
			"javascript": "if (!record || record.expiresAt < Date.now() || record.attempts >= 5) throw new Error(\"invalid\");\nif (!timingSafeEqual(record.hash, hash(code))) throw new Error(\"invalid\");",
		},
		References: []string{"CWE-287", "OWASP A07:2021"},
		Heuristic:  true, Status: model.StatusNeedsInvestigation,
	},
	{
		ID: "SAST-WEAK-RANDOM", Category: "weak_random", Title: "Non-cryptographic randomness used for security value",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-330"}, OWASP: "A02:2021 Cryptographic Failures",
		Description: "A predictable pseudo-random generator is used to create a token, OTP, password reset code, or secret.",
		Impact:      "An attacker can predict or reproduce the generated value and bypass authentication or token flows.",
		Remediation: "Use a cryptographically secure random generator for all security-sensitive values.",
		FixExamples: map[string]string{
			"python":     "import secrets\ntoken = secrets.token_urlsafe(32)",
			"javascript": "const crypto = require(\"crypto\");\nconst token = crypto.randomBytes(32).toString(\"hex\");",
			"php":        "$token = bin2hex(random_bytes(32));",
			"java":       "byte[] bytes = new byte[32];\nnew SecureRandom().nextBytes(bytes);",
			"go":         "b := make([]byte, 32)\n_, _ = rand.Read(b)  // crypto/rand",
			"ruby":       "token = SecureRandom.hex(32)",
			"csharp":     "var bytes = RandomNumberGenerator.GetBytes(32);",
		},
		References: []string{"CWE-330", "OWASP A02:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-SESSION", Category: "session_weakness", Title: "Insecure session configuration",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-614"}, OWASP: "A05:2021 Security Misconfiguration",
		Description: "Session or cookie configuration disables a protective flag such as Secure, HttpOnly, or SameSite.",
		Impact:      "Session cookies may be exposed to script or transmitted over insecure connections.",
		Remediation: "Enable HttpOnly, Secure, and SameSite=Lax or Strict for session cookies.",
		FixExamples: map[string]string{
			"python":     "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = \"Lax\"",
			"javascript": "res.cookie(\"sid\", sessionId, { httpOnly: true, secure: true, sameSite: \"lax\" });",
			"php":        "session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);",
			"java":       "Cookie cookie = new Cookie(\"JSESSIONID\", id);\ncookie.setHttpOnly(true); cookie.setSecure(true);",
		},
		References: []string{"CWE-614", "OWASP A05:2021"},
		Heuristic:  true, Deterministic: true, Status: model.StatusConfirmed,
	},
	{
		ID: "SAST-CRYPTO", Category: "crypto_weakness", Title: "Weak cryptographic algorithm",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-327"}, OWASP: "A02:2021 Cryptographic Failures",
		Description: "A broken or weak cryptographic primitive is used (for example MD5, SHA1, DES, or ECB mode).",
		Impact:      "Hashes or ciphertext may be forged, reversed, or confidentiality may be lost.",
		Remediation: "Use SHA-256 or better for integrity, bcrypt/scrypt/argon2 for passwords, and AES-GCM for encryption.",
		FixExamples: map[string]string{
			"python":     "hashlib.sha256(data).hexdigest()\n# passwords: bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
			"javascript": "crypto.createHash(\"sha256\").update(data).digest(\"hex\");",
			"php":        "hash('sha256', $data);\npassword_hash($password, PASSWORD_DEFAULT);",
			"java":       "MessageDigest.getInstance(\"SHA-256\").digest(data);",
			"go":         "sha256.Sum256(data)",
		},
		References: []string{"CWE-327", "OWASP A02:2021"},
	},
	{
		ID: "SAST-API", Category: "insecure_api", Title: "Insecure API configuration",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-942"}, OWASP: "A05:2021 Security Misconfiguration",
		Description: "API or CORS configuration allows permissive cross-origin access with credentials or wildcard origins.",
		Impact:      "Untrusted sites may read authenticated API responses or interact with the API on behalf of users.",
		Remediation: "Restrict allowed origins to a known allowlist and avoid credential sharing with wildcard origins.",
		FixExamples: map[string]string{
			"python":     "CORS(app, origins=[\"https://app.example.com\"], supports_credentials=True)",
			"javascript": "app.use(cors({ origin: [\"https://app.example.com\"], credentials: true }));",
			"java":       "@CrossOrigin(origins = \"https://app.example.com\")",
		},
		References: []string{"CWE-942", "OWASP A05:2021"},
		Heuristic:  true, Deterministic: true, Status: model.StatusConfirmed,
	},
	{
		ID: "SAST-SENSITIVE", Category: "sensitive_data_exposure", Title: "Sensitive data written to logs or responses",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-532"}, OWASP: "A09:2021 Security Logging and Monitoring Failures",
		Description: "A credential, token, or password value is logged or exposed in application output.",
		Impact:      "Secrets may leak into log aggregation systems or be exposed to users who should not see them.",
		Remediation: "Remove sensitive values from logs and responses, or redact them before output.",
		FixExamples: map[string]string{
			"python":     "logger.info(\"login attempt for user=%s\", username)",
			"javascript": "console.log(\"login attempt\", { username });",
			"php":        "error_log('login attempt for ' . $username);",
			"java":       "log.info(\"login attempt for {}\", username);",
		},
		References: []string{"CWE-532", "OWASP A09:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-BIZLOGIC", Category: "business_logic", Title: "Unvalidated business logic input",
		Severity: model.SeverityMedium, CWEs: []string{"CWE-840"}, OWASP: "A04:2021 Insecure Design",
		Description: "A quantity, price, or state transition from request data is used without domain validation.",
		Impact:      "An attacker may abuse the workflow for negative quantities, free purchases, or repeated actions.",
		Remediation: "Validate quantities and state transitions on the server against explicit business rules.",
		FixExamples: map[string]string{
			"python":     "quantity = int(data.get(\"quantity\", 0))\nif quantity < 1 or quantity > 100:\n    abort(400)",
			"javascript": "const quantity = Number(req.body.quantity);\nif (!Number.isInteger(quantity) || quantity < 1) return res.status(400).end();",
		},
		References: []string{"CWE-840", "OWASP A04:2021"},
		Heuristic:  true, Status: model.StatusPotential,
	},
	{
		ID: "SAST-HARDCODED", Category: "hardcoded_credentials", Title: "Hardcoded credentials",
		Severity: model.SeverityHigh, CWEs: []string{"CWE-798"}, OWASP: "A07:2021 Identification and Authentication Failures",
		Description: "A credential is embedded directly in source code.",
		Impact:      "Anyone with source access can reuse the credential.",
		Remediation: "Store credentials in environment variables or a secrets manager and rotate exposed values.",
		FixExamples: map[string]string{
			"python":     "password = os.environ[\"DB_PASSWORD\"]",
			"javascript": "const password = process.env.DB_PASSWORD;",
			"java":       "String password = System.getenv(\"DB_PASSWORD\");",
		},
		References: []string{"CWE-798", "OWASP A07:2021"},
	},
}

var rulesByID = func() map[string]*Rule {
	m := map[string]*Rule{}
	for _, r := range ruleList {
		m[r.ID] = r
	}
	return m
}()

func LookupRule(id string) *Rule { return rulesByID[id] }

func AllRules() []*Rule { return ruleList }

func fixExample(r *Rule, lang string) string {
	if ex, ok := r.FixExamples[lang]; ok {
		return ex
	}
	if ex, ok := r.FixExamples["python"]; ok {
		return ex
	}
	for _, ex := range r.FixExamples {
		return ex
	}
	return ""
}
