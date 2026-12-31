package remediate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"vulnera/internal/engine/sast"
	"vulnera/internal/engine/secrets"
	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type Template struct {
	What         string
	Why          string
	Abuse        string
	Fix          string
	Verification string
	Variants     map[string]string
}

var templates = map[string]Template{
	"sql_injection": {
		What:         "Untrusted input is concatenated or interpolated into a SQL statement.",
		Why:          "The database receives attacker-controlled SQL syntax instead of data.",
		Abuse:        "An attacker supplies a value such as ' OR 1=1 -- to read other rows, bypass login, or stacked queries to modify data.",
		Fix:          "Use parameterized queries with bound placeholders. Never join user input into SQL text.",
		Verification: "Re-run the scan and confirm the finding is gone. Run the affected query with quote characters and verify they are treated as data.",
		Variants: map[string]string{
			"python":     "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))",
			"django":     "User.objects.filter(id=user_id).first()",
			"flask":      "db.session.execute(text(\"SELECT * FROM users WHERE id = :id\"), {\"id\": user_id})",
			"javascript": "db.query(\"SELECT * FROM users WHERE id = ?\", [userId]);",
			"express":    "db.query(\"SELECT * FROM users WHERE id = ?\", [req.params.id]);",
			"php":        "$stmt = $pdo->prepare(\"SELECT * FROM users WHERE id = ?\");\n$stmt->execute([$id]);",
			"java":       "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\nps.setLong(1, id);",
			"spring":     "@Query(\"SELECT u FROM User u WHERE u.id = :id\")\nUser findById(@Param(\"id\") Long id);",
			"go":         "row := db.QueryRow(\"SELECT * FROM users WHERE id = $1\", id)",
		},
	},
	"xss": {
		What:         "Untrusted input reaches an HTML output sink without output encoding.",
		Why:          "The browser interprets attacker-controlled text as HTML or script.",
		Abuse:        "An attacker stores or reflects a script payload that runs in another user's session and steals cookies or performs actions.",
		Fix:          "Use context-aware output encoding and auto-escaping templates. Do not write raw HTML from request data.",
		Verification: "Re-run the scan and submit a harmless marker such as <b>test</b> in the input. Confirm the response shows escaped text.",
		Variants: map[string]string{
			"python":     "return render_template(\"profile.html\", name=name)  # autoescaped",
			"flask":      "return render_template(\"profile.html\", name=name)",
			"django":     "{{ name }}  {# Django templates autoescape by default #}",
			"javascript": "element.textContent = value;",
			"express":    "res.render(\"profile\", { name });",
			"php":        "echo htmlspecialchars($value, ENT_QUOTES, 'UTF-8');",
			"java":       "out.print(HtmlUtils.htmlEscape(value));",
			"spring":     "model.addAttribute(\"name\", name);  // Thymeleaf th:text escapes by default",
			"go":         "template.HTMLEscapeString(value)",
		},
	},
	"ssrf": {
		What:         "A user-controlled URL reaches an outbound request.",
		Why:          "The server makes requests on behalf of the attacker to arbitrary destinations.",
		Abuse:        "An attacker points the URL at cloud metadata (169.254.169.254) or internal admin services and reads the response.",
		Fix:          "Validate the destination against an allowlist of hosts, resolve and block private and link-local IP ranges, and disable redirects.",
		Verification: "Re-run the scan and test with an external host, a private IP literal, and a redirect target to confirm all are rejected.",
		Variants: map[string]string{
			"python":     "if urlparse(url).hostname not in ALLOWED_HOSTS:\n    abort(400)\nrequests.get(url, timeout=5, allow_redirects=False)",
			"javascript": "if (!allowedHosts.has(new URL(url).hostname)) return res.status(400).end();\nawait fetch(url, { redirect: \"manual\" });",
			"php":        "if (!in_array(parse_url($url, PHP_URL_HOST), $allowed, true)) { abort(400); }",
			"java":       "URI uri = URI.create(url);\nif (!ALLOWED.contains(uri.getHost())) throw new IllegalArgumentException();",
			"go":         "u, _ := url.Parse(raw)\nif !allowedHosts[u.Hostname()] { return errors.New(\"blocked\") }",
		},
	},
	"command_injection": {
		What:         "Untrusted input reaches an operating system command sink.",
		Why:          "Shell metacharacters in the input are interpreted by the command shell.",
		Abuse:        "An attacker appends ; cat /etc/passwd or a reverse shell command to an argument and executes it on the server.",
		Fix:          "Avoid the shell. Call an argument-vector API and allowlist or validate every argument.",
		Verification: "Re-run the scan. Send an argument containing ; id and confirm it is treated as one literal argument.",
		Variants: map[string]string{
			"python":     "subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False, check=True)",
			"javascript": "execFile(\"ping\", [\"-c\", \"1\", host]);",
			"php":        "exec(\"ping -c 1 \" . escapeshellarg($host), $out);",
			"java":       "new ProcessBuilder(\"ping\", \"-c\", \"1\", host).start();",
			"spring":     "new ProcessBuilder(\"ping\", \"-c\", \"1\", host).start();",
			"go":         "exec.Command(\"ping\", \"-c\", \"1\", host).Run()",
		},
	},
	"path_traversal": {
		What:         "User-controlled input is used to construct a filesystem path.",
		Why:          "The path can escape the intended directory with ../ sequences or absolute paths.",
		Abuse:        "An attacker requests ../../etc/passwd or a configuration file and downloads its contents.",
		Fix:          "Resolve the final path against the base directory, reject paths outside it, and use basename for single file names.",
		Verification: "Re-run the scan and request a traversal filename. Confirm the response is an error and no file outside the base is returned.",
		Variants: map[string]string{
			"python":     "safe = os.path.basename(name)\nfull = os.path.realpath(os.path.join(BASE_DIR, safe))\nif not full.startswith(BASE_DIR): abort(404)",
			"flask":      "return send_from_directory(BASE_DIR, secure_filename(name))",
			"javascript": "const safe = path.basename(name);\nconst full = path.join(BASE_DIR, safe);",
			"express":    "res.sendFile(path.basename(name), { root: BASE_DIR });",
			"php":        "$safe = basename($_GET['file']);\n$path = __DIR__ . '/uploads/' . $safe;",
			"java":       "Path base = Paths.get(BASE_DIR).toRealPath();\nPath p = base.resolve(name).normalize();\nif (!p.startsWith(base)) throw new SecurityException();",
			"spring":     "Path p = Paths.get(BASE_DIR).resolve(name).normalize();\nif (!p.startsWith(Paths.get(BASE_DIR))) throw new SecurityException();",
			"go":         "safe := filepath.Base(name)\nfull := filepath.Join(baseDir, safe)",
		},
	},
	"lfi": {
		What:         "User-controlled input selects a file that is included or loaded as code.",
		Why:          "The application can be tricked into executing or reading arbitrary files.",
		Abuse:        "An attacker chooses a local file or an uploaded file to execute code or disclose configuration.",
		Fix:          "Map user input to a fixed allowlist of template or file keys. Never build include paths from request data.",
		Verification: "Re-run the scan and request an unknown page key. Confirm it falls back safely and never reads outside the allowlist.",
		Variants: map[string]string{
			"php":    "$pages = ['home' => 'home.php', 'about' => 'about.php'];\ninclude $pages[$page] ?? 'home.php';",
			"python": "PAGES = {\"home\": \"home.html\", \"about\": \"about.html\"}\ntemplate = PAGES.get(page, \"home.html\")",
		},
	},
	"insecure_deserialization": {
		What:         "Untrusted data is passed to a deserialization sink.",
		Why:          "The deserializer can construct arbitrary objects or execute code.",
		Abuse:        "An attacker sends a crafted serialized payload that triggers a gadget chain during deserialization.",
		Fix:          "Use a data-only format such as JSON with schema validation, or a safe loader that cannot construct arbitrary objects.",
		Verification: "Re-run the scan and send malformed JSON. Confirm it is rejected without invoking object construction.",
		Variants: map[string]string{
			"python":     "data = json.loads(payload)\n# or yaml.safe_load(payload)",
			"javascript": "const data = JSON.parse(payload);",
			"php":        "$data = json_decode($payload, true);",
			"java":       "ObjectMapper mapper = new ObjectMapper();\nMyDto dto = mapper.readValue(payload, MyDto.class);",
			"ruby":       "data = JSON.parse(payload)",
			"csharp":     "var dto = JsonSerializer.Deserialize<MyDto>(payload);",
		},
	},
	"open_redirect": {
		What:         "A user-controlled value is used as a redirect destination.",
		Why:          "The site can be used to send users to attacker-controlled destinations.",
		Abuse:        "An attacker shares a trusted link that redirects victims to a phishing page.",
		Fix:          "Allowlist redirect targets or accept only relative paths without a host component.",
		Verification: "Re-run the scan and test with https://evil.example and //evil.example. Confirm both fall back to a safe local path.",
		Variants: map[string]string{
			"python":     "if not next_url.startswith(\"/\") or next_url.startswith(\"//\"):\n    next_url = \"/\"\nreturn redirect(next_url)",
			"javascript": "if (!/^\\/(?!\\/)/.test(next)) next = \"/\";\nres.redirect(next);",
			"php":        "if (strpos($next, '/') !== 0 || strpos($next, '//') === 0) { $next = '/'; }\nheader('Location: ' . $next);",
			"java":       "if (!next.startsWith(\"/\") || next.startsWith(\"//\")) next = \"/\";\nresponse.sendRedirect(next);",
		},
	},
	"prototype_pollution": {
		What:         "User-controlled object keys are merged into an object without blocking prototype keys.",
		Why:          "Merging attacker keys can modify Object.prototype and affect unrelated authorization or logic checks.",
		Abuse:        "An attacker sends a JSON body containing __proto__ or constructor keys that poison prototype properties.",
		Fix:          "Reject __proto__, constructor, and prototype keys or copy only explicitly allowed keys.",
		Verification: "Re-run the scan and send a payload with __proto__. Confirm the key is rejected and no prototype property changes.",
		Variants: map[string]string{
			"javascript": "const allowed = new Set([\"theme\", \"locale\"]);\nfor (const k of Object.keys(req.body)) {\n  if (allowed.has(k)) target[k] = req.body[k];\n}",
			"express":    "const allowed = new Set([\"theme\", \"locale\"]);\nconst clean = Object.fromEntries(Object.entries(req.body).filter(([k]) => allowed.has(k)));",
		},
	},
	"insecure_jwt": {
		What:         "JWT signature verification is disabled or the none algorithm is accepted.",
		Why:          "The application trusts token claims without proving the token was issued by the trusted authority.",
		Abuse:        "An attacker crafts a token with an admin role and a none or forged signature and gains access.",
		Fix:          "Verify the signature with an expected algorithm and key. Never accept the none algorithm.",
		Verification: "Re-run the scan and send a token with a modified claim. Confirm the API rejects it with 401.",
		Variants: map[string]string{
			"python":     "jwt.decode(token, key, algorithms=[\"RS256\"], options={\"verify_signature\": True})",
			"flask":      "jwt.decode(token, PUBLIC_KEY, algorithms=[\"RS256\"])",
			"django":     "jwt.decode(token, PUBLIC_KEY, algorithms=[\"RS256\"])",
			"javascript": "jwt.verify(token, publicKey, { algorithms: [\"RS256\"] });",
			"express":    "jwt.verify(token, publicKey, { algorithms: [\"RS256\"] });",
			"java":       "Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);",
			"spring":     "Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);",
			"go":         "jwt.Parse(tokenString, keyFunc, jwt.WithValidMethods([]string{\"RS256\"}))",
		},
	},
	"mass_assignment": {
		What:         "Request body fields are bound directly to a model or object.",
		Why:          "Clients can set fields that should be controlled only by the server, such as role or balance.",
		Abuse:        "An attacker adds is_admin=true or balance=99999 to a profile update request and escalates privileges.",
		Fix:          "Bind request data to an explicit allowlist of fields or a dedicated input schema.",
		Verification: "Re-run the scan and send an extra is_admin field. Confirm it is ignored and not persisted.",
		Variants: map[string]string{
			"python":     "data = request.get_json() or {}\nuser = User(email=data.get(\"email\"), name=data.get(\"name\"))",
			"flask":      "data = request.get_json() or {}\nuser = User(email=data.get(\"email\"), name=data.get(\"name\"))",
			"javascript": "const { email, name } = req.body;\nconst user = new User({ email, name });",
			"express":    "const { email, name } = req.body;\nconst user = new User({ email, name });",
			"php":        "$data = $request->only(['name', 'email']);\n$user->fill($data);",
			"java":       "UserDto dto = mapper.convertValue(body, UserDto.class);\nuser.setName(dto.getName());",
			"spring":     "UserInput in = mapper.convertValue(body, UserInput.class);\nuser.setName(in.getName());",
			"ruby":       "User.create(params.require(:user).permit(:name, :email))",
			"csharp":     "var input = new UserInput { Name = dto.Name, Email = dto.Email };",
		},
	},
	"idor": {
		What:         "An object is fetched by an identifier from the request without an ownership or tenant scope.",
		Why:          "The lookup trusts the identifier without proving the caller may access that object.",
		Abuse:        "An attacker changes order_id or user_id to another user's identifier and reads or modifies their data.",
		Fix:          "Scope every object lookup to the authenticated user or tenant.",
		Verification: "Re-run the scan and request another user's object ID with a normal user token. Confirm the API returns 404 or 403.",
		Variants: map[string]string{
			"python":     "order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()",
			"flask":      "order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()",
			"django":     "order = get_object_or_404(Order, id=order_id, user=request.user)",
			"javascript": "const order = await Order.findOne({ _id: id, userId: req.user.id });",
			"express":    "const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });",
			"php":        "$order = Order::where('id', $id)->where('user_id', $user->id)->first();",
			"java":       "Order order = orderRepo.findByIdAndOwnerId(id, currentUserId);",
			"spring":     "Order order = orderRepo.findByIdAndOwnerId(id, currentUserId);",
			"go":         "row := db.QueryRow(\"SELECT * FROM orders WHERE id = $1 AND user_id = $2\", id, userID)",
		},
	},
	"broken_auth": {
		What:         "A sensitive route handler has no visible authentication requirement.",
		Why:          "Unauthenticated requests can reach data or privileged actions.",
		Abuse:        "An attacker calls the endpoint directly without logging in and reads or changes records.",
		Fix:          "Require authentication middleware or a decorator on the route and enforce authorization for the action.",
		Verification: "Re-run the scan and call the route without credentials. Confirm it returns 401 or 403.",
		Variants: map[string]string{
			"python":     "@app.route(\"/admin/users\")\n@login_required\ndef admin_users():\n    ...",
			"flask":      "@app.route(\"/admin/users\")\n@login_required\ndef admin_users():\n    ...",
			"django":     "@login_required\ndef admin_users(request):\n    ...",
			"javascript": "app.get(\"/admin/users\", requireAuth, adminOnly, (req, res) => { ... });",
			"express":    "app.get(\"/admin/users\", requireAuth, adminOnly, (req, res) => { ... });",
			"java":       "@PreAuthorize(\"hasRole('ADMIN')\")\n@GetMapping(\"/admin/users\")\npublic List<User> users() { ... }",
			"spring":     "@PreAuthorize(\"hasRole('ADMIN')\")\n@GetMapping(\"/admin/users\")\npublic List<User> users() { ... }",
			"go":         "mux.Handle(\"/admin/users\", requireAuth(http.HandlerFunc(adminUsers)))",
		},
	},
	"auth_bypass": {
		What:         "An authorization flag or role is read from request data and trusted.",
		Why:          "The client controls a value that should come only from the server-side authenticated identity.",
		Abuse:        "An attacker adds role=admin or is_admin=true to a request and passes the authorization check.",
		Fix:          "Derive roles and authorization decisions exclusively from the authenticated server-side session or token claims.",
		Verification: "Re-run the scan and send role/admin fields in the request. Confirm the server ignores them.",
		Variants: map[string]string{
			"python":     "is_admin = current_user.is_admin",
			"javascript": "const isAdmin = req.user.role === \"admin\";",
			"php":        "$isAdmin = $user->hasRole('admin');",
			"java":       "boolean isAdmin = SecurityContextHolder.getContext().getAuthentication().getAuthorities().contains(ADMIN);",
		},
	},
	"privilege_escalation": {
		What:         "A privilege field on a user or session is assigned from request data.",
		Why:          "The client can assign itself a higher privilege level.",
		Abuse:        "An attacker sets role=admin or is_admin=true during registration or profile update.",
		Fix:          "Never assign role or privilege flags from request input. Set them only in trusted administrative flows.",
		Verification: "Re-run the scan and send role=admin in the request. Confirm the stored role remains the default.",
		Variants: map[string]string{
			"python":     "user.role = \"user\"",
			"javascript": "user.role = \"user\";",
			"java":       "user.setRole(Role.USER);",
		},
	},
	"payment_manipulation": {
		What:         "A price, amount, or quantity from request data is used directly in a payment or order operation.",
		Why:          "The client can choose how much it is charged or how many items it receives.",
		Abuse:        "An attacker submits price=0.01 or quantity=-100 to buy items for free or manipulate totals.",
		Fix:          "Look up prices and totals on the server from trusted product data and validate quantity bounds.",
		Verification: "Re-run the scan and submit a modified price in the request. Confirm the server ignores it and charges the catalog price.",
		Variants: map[string]string{
			"python":     "product = Product.query.get(product_id)\namount = product.price * quantity\ncharge(user, amount)",
			"javascript": "const product = await Product.findById(productId);\nconst amount = product.price * quantity;\nawait charge(user, amount);",
			"php":        "$product = Product::find($productId);\n$amount = $product->price * $quantity;\ncharge($user, $amount);",
			"java":       "BigDecimal amount = product.getPrice().multiply(BigDecimal.valueOf(quantity));\npaymentService.charge(user, amount);",
		},
	},
	"race_condition": {
		What:         "A resource is checked and later modified without a transaction, lock, or atomic update.",
		Why:          "Concurrent requests can both pass the check before either update is applied.",
		Abuse:        "An attacker sends parallel withdrawal or checkout requests to overspend a balance or over-allocate stock.",
		Fix:          "Use a database transaction with row locking or an atomic conditional update.",
		Verification: "Re-run the scan and run the operation concurrently in a test environment. Confirm only the allowed number of operations succeed.",
		Variants: map[string]string{
			"python":     "with db.transaction():\n    row = db.execute(\"SELECT balance FROM accounts WHERE id = ? FOR UPDATE\", (id,)).one()\n    if row.balance >= amount:\n        db.execute(\"UPDATE accounts SET balance = balance - ? WHERE id = ?\", (amount, id))",
			"javascript": "await db.transaction(async (tx) => {\n  const acc = await tx.query(\"SELECT balance FROM accounts WHERE id = ? FOR UPDATE\", [id]);\n  if (acc.balance >= amount) await tx.query(\"UPDATE accounts SET balance = balance - ? WHERE id = ?\", [amount, id]);\n});",
			"java":       "@Transactional\npublic void withdraw(Long id, BigDecimal amount) {\n  Account a = repo.findByIdForUpdate(id);\n  if (a.getBalance().compareTo(amount) >= 0) a.setBalance(a.getBalance().subtract(amount));\n}",
			"go":         "tx, _ := db.Begin()\nrow := tx.QueryRow(\"SELECT balance FROM accounts WHERE id = $1 FOR UPDATE\", id)\n// check and update inside tx",
		},
	},
	"otp_bypass": {
		What:         "One-time codes are compared directly without visible expiry, attempt limiting, or constant-time comparison.",
		Why:          "Codes can be brute forced, replayed, or leaked through comparison timing.",
		Abuse:        "An attacker brute forces a short OTP or replays an old code without limit.",
		Fix:          "Store hashed OTPs with a short expiry and attempt counter, and compare in constant time.",
		Verification: "Re-run the scan and verify expired codes and repeated attempts are rejected.",
		Variants: map[string]string{
			"python":     "if not otp_record.is_valid() or not hmac.compare_digest(otp_record.hash, hash_otp(code)):\n    abort(400)",
			"javascript": "if (!record || record.expiresAt < Date.now() || record.attempts >= 5) throw new Error(\"invalid\");\nif (!timingSafeEqual(record.hash, hash(code))) throw new Error(\"invalid\");",
		},
	},
	"weak_random": {
		What:         "A predictable pseudo-random generator is used for a security-sensitive value.",
		Why:          "The output can be predicted or reproduced by an attacker.",
		Abuse:        "An attacker predicts a password reset token or OTP and takes over an account.",
		Fix:          "Use a cryptographically secure random generator for all security-sensitive values.",
		Verification: "Re-run the scan and confirm new tokens are generated with the cryptographic API.",
		Variants: map[string]string{
			"python":     "import secrets\ntoken = secrets.token_urlsafe(32)",
			"javascript": "const crypto = require(\"crypto\");\nconst token = crypto.randomBytes(32).toString(\"hex\");",
			"php":        "$token = bin2hex(random_bytes(32));",
			"java":       "byte[] bytes = new byte[32];\nnew SecureRandom().nextBytes(bytes);",
			"go":         "b := make([]byte, 32)\n_, _ = rand.Read(b)  // crypto/rand",
			"ruby":       "token = SecureRandom.hex(32)",
			"csharp":     "var bytes = RandomNumberGenerator.GetBytes(32);",
		},
	},
	"session_weakness": {
		What:         "Session or cookie configuration disables a protective flag such as Secure, HttpOnly, or SameSite.",
		Why:          "Session cookies can be read by script or sent over insecure connections.",
		Abuse:        "An attacker steals a session cookie through XSS or network interception and hijacks the session.",
		Fix:          "Enable HttpOnly, Secure, and SameSite=Lax or Strict for session cookies.",
		Verification: "Re-run the scan and inspect the Set-Cookie header. Confirm all three attributes are present.",
		Variants: map[string]string{
			"python":     "SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = \"Lax\"",
			"flask":      "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE=\"Lax\")",
			"javascript": "res.cookie(\"sid\", sessionId, { httpOnly: true, secure: true, sameSite: \"lax\" });",
			"express":    "res.cookie(\"sid\", sessionId, { httpOnly: true, secure: true, sameSite: \"lax\" });",
			"php":        "session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);",
			"java":       "Cookie cookie = new Cookie(\"JSESSIONID\", id);\ncookie.setHttpOnly(true);\ncookie.setSecure(true);",
		},
	},
	"crypto_weakness": {
		What:         "A broken or weak cryptographic primitive is used.",
		Why:          "Weak hashes and ciphers can be reversed, forged, or attacked with practical techniques.",
		Abuse:        "An attacker cracks stored password hashes or forges integrity values created with MD5 or SHA1.",
		Fix:          "Use SHA-256 or better for integrity, bcrypt/scrypt/argon2 for passwords, and AES-GCM for encryption.",
		Verification: "Re-run the scan and confirm the weak algorithm is no longer referenced.",
		Variants: map[string]string{
			"python":     "hashlib.sha256(data).hexdigest()\n# passwords: bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
			"javascript": "crypto.createHash(\"sha256\").update(data).digest(\"hex\");",
			"php":        "hash('sha256', $data);\npassword_hash($password, PASSWORD_DEFAULT);",
			"java":       "MessageDigest.getInstance(\"SHA-256\").digest(data);",
			"go":         "sha256.Sum256(data)",
		},
	},
	"insecure_api": {
		What:         "API or CORS configuration allows permissive cross-origin access or credentials with wildcard origins.",
		Why:          "Untrusted sites can read authenticated API responses or act on behalf of users.",
		Abuse:        "An attacker hosts a page that fetches sensitive API data from the victim's authenticated browser.",
		Fix:          "Restrict allowed origins to a known allowlist and avoid credential sharing with wildcard origins.",
		Verification: "Re-run the scan and send a request with an untrusted Origin header. Confirm it is rejected or has no CORS allow header.",
		Variants: map[string]string{
			"python":     "CORS(app, origins=[\"https://app.example.com\"], supports_credentials=True)",
			"flask":      "CORS(app, origins=[\"https://app.example.com\"], supports_credentials=True)",
			"javascript": "app.use(cors({ origin: [\"https://app.example.com\"], credentials: true }));",
			"express":    "app.use(cors({ origin: [\"https://app.example.com\"], credentials: true }));",
			"java":       "@CrossOrigin(origins = \"https://app.example.com\")",
			"spring":     "@CrossOrigin(origins = \"https://app.example.com\")",
		},
	},
	"sensitive_data_exposure": {
		What:         "A credential, token, or password value is logged or exposed in application output.",
		Why:          "Sensitive values end up in log aggregators, monitoring tools, or responses.",
		Abuse:        "An attacker with log access or a shared dashboard reads credentials and reuses them.",
		Fix:          "Remove sensitive values from logs and responses, or redact them before output.",
		Verification: "Re-run the scan and inspect log output for credential values. Confirm they are absent or redacted.",
		Variants: map[string]string{
			"python":     "logger.info(\"login attempt for user=%s\", username)",
			"javascript": "console.log(\"login attempt\", { username });",
			"php":        "error_log('login attempt for ' . $username);",
			"java":       "log.info(\"login attempt for {}\", username);",
		},
	},
	"xxe": {
		What:         "Untrusted XML is parsed with external entity resolution or DTD processing enabled.",
		Why:          "XML parsers can resolve external entities to local files or remote URLs.",
		Abuse:        "An attacker sends an XML document with an external entity that reads /etc/passwd or calls an internal service.",
		Fix:          "Disable DTDs and external entities in the XML parser or use a safe parser configuration.",
		Verification: "Re-run the scan and send an XML document with an external entity. Confirm parsing fails safely with no file content returned.",
		Variants: map[string]string{
			"python": "parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)\ntree = etree.parse(source, parser)",
			"java":   "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);",
			"php":    "libxml_disable_entity_loader(true);\n$xml = simplexml_load_string($data, 'SimpleXMLElement', LIBXML_NONET);",
		},
	},
	"business_logic": {
		What:         "A quantity, price, or state transition from request data is used without domain validation.",
		Why:          "The business workflow trusts client-supplied constraints.",
		Abuse:        "An attacker submits negative quantities, repeated transitions, or out-of-range values to abuse the workflow.",
		Fix:          "Validate quantities and state transitions on the server against explicit business rules.",
		Verification: "Re-run the scan and send boundary values such as 0, negative, and very large numbers. Confirm they are rejected.",
		Variants: map[string]string{
			"python":     "quantity = int(data.get(\"quantity\", 0))\nif quantity < 1 or quantity > 100:\n    abort(400)",
			"javascript": "const quantity = Number(req.body.quantity);\nif (!Number.isInteger(quantity) || quantity < 1) return res.status(400).end();",
		},
	},
	"hardcoded_secret": {
		What:         "A credential or secret value is committed in source code.",
		Why:          "Anyone with repository or artifact access can reuse the secret.",
		Abuse:        "An attacker retrieves the secret from git history or a container image and uses it against the service.",
		Fix:          "Revoke and rotate the value, then load it from environment variables or a secrets manager at runtime.",
		Verification: "Re-run the scan and confirm the secret pattern is gone. Verify the old credential is revoked at the provider.",
		Variants: map[string]string{
			"python":     "import os\nvalue = os.environ[\"APP_SECRET\"]",
			"javascript": "const value = process.env.APP_SECRET;",
			"php":        "$value = getenv('APP_SECRET');",
			"java":       "String value = System.getenv(\"APP_SECRET\");",
			"go":         "value := os.Getenv(\"APP_SECRET\")",
			"ruby":       "value = ENV['APP_SECRET']",
			"csharp":     "var value = Environment.GetEnvironmentVariable(\"APP_SECRET\");",
		},
	},
	"vulnerable_dependency": {
		What:         "A dependency version with known security advisories is installed.",
		Why:          "Advisories describe publicly documented flaws that attackers can reproduce.",
		Abuse:        "An attacker exploits a known flaw in the referenced library when the vulnerable feature is reachable.",
		Fix:          "Upgrade the package to the listed fixed version or later and regenerate the lockfile. If no fix exists, remove or isolate the dependency.",
		Verification: "Re-run the scan and the dependency lock check. Confirm the advisory no longer matches the installed version.",
		Variants: map[string]string{
			"python":     "pip install --upgrade package",
			"javascript": "npm install package@fixed-version && npm audit",
			"go":         "go get package@vX.Y.Z",
			"java":       "update the dependency version in pom.xml or build.gradle",
			"php":        "composer update package",
		},
	},
	"malicious_package": {
		What:         "The installed package matches a malicious package advisory.",
		Why:          "Malicious packages can execute code during install or runtime and steal data.",
		Abuse:        "The package runs an install script or backdoor that exfiltrates credentials or modifies build output.",
		Fix:          "Remove the package immediately, regenerate lockfiles, rotate exposed credentials, and audit logs and artifacts.",
		Verification: "Confirm the package is absent from manifests, lockfiles, node_modules, site-packages, and build caches.",
		Variants: map[string]string{
			"python":     "pip uninstall -y package",
			"javascript": "npm uninstall package && rm -rf node_modules package-lock.json && npm install",
			"generic":    "Remove the package from the manifest and lockfile, then rebuild clean environments.",
		},
	},
	"typosquat": {
		What:         "The dependency name closely resembles a popular package name.",
		Why:          "Lookalike names are commonly registered to deliver malicious code.",
		Abuse:        "An attacker publishes the lookalike package and waits for a typo in a manifest or install command.",
		Fix:          "Verify the intended package name, replace the lookalike with the legitimate package, and pin integrity hashes.",
		Verification: "Re-run the scan and confirm the package name matches the intended reviewed dependency.",
		Variants: map[string]string{
			"generic": "Replace the lookalike package with the reviewed package name and regenerate the lockfile.",
		},
	},
	"eol_framework": {
		What:         "The framework version is past its end-of-life date.",
		Why:          "End-of-life frameworks no longer receive security updates.",
		Abuse:        "An attacker uses a known unpatched vulnerability that will never be fixed in this version line.",
		Fix:          "Upgrade to a maintained version or migrate to a supported framework.",
		Verification: "Re-run the scan and confirm the installed version is at or above the maintained threshold.",
		Variants: map[string]string{
			"generic": "Upgrade the framework to the maintained version and run the test suite.",
		},
	},
	"dependency_confusion": {
		What:         "An unscoped, private-looking package name can be resolved from a public registry.",
		Why:          "Build systems may prefer a public package with the same name over the private one.",
		Abuse:        "An attacker publishes a public package with the internal name and gets code execution in CI or production.",
		Fix:          "Use a scoped package name and configure the scope to resolve only from the private registry with integrity pinning.",
		Verification: "Verify package resolution logs point to the private registry and the lockfile contains the expected integrity hash.",
		Variants: map[string]string{
			"javascript": "npm config set @company:registry https://registry.internal.example/",
			"python":     "pip install --index-url https://registry.internal.example/simple --require-hashes -r requirements.txt",
		},
	},
	"dockerfile": {
		What:         "The Dockerfile contains an insecure build or runtime configuration.",
		Why:          "Container defaults such as root users, mutable base images, and embedded secrets weaken isolation and reproducibility.",
		Abuse:        "An attacker who compromises the container gains root privileges or pulls a tampered base image.",
		Fix:          "Use non-root users, pin base images, avoid secrets in build instructions, and add a health check.",
		Verification: "Rebuild the image and inspect the user, base image digest, history, and health check configuration.",
		Variants: map[string]string{
			"dockerfile": "FROM python:3.12.4-slim@sha256:<digest>\nRUN useradd -r -u 10001 appuser\nUSER appuser\nHEALTHCHECK --interval=30s CMD curl -f http://localhost:8000/healthz || exit 1",
		},
	},
	"docker_compose": {
		What:         "The compose service uses a risky runtime setting.",
		Why:          "Privileged mode, host networking, the Docker socket, dangerous capabilities, and plaintext passwords break container isolation.",
		Abuse:        "An attacker inside the container can control the host or read credentials from the compose file.",
		Fix:          "Remove privileged settings and host namespace sharing, drop capabilities, and reference secrets from environment or secret stores.",
		Verification: "Run docker compose config and inspect the rendered service settings to confirm the risky options are removed.",
		Variants: map[string]string{
			"yaml": "services:\n  app:\n    network_mode: bridge\n    privileged: false\n    cap_drop:\n      - ALL\n    environment:\n      - DB_PASSWORD=${DB_PASSWORD}",
		},
	},
	"kubernetes": {
		What:         "The Kubernetes workload lacks a secure pod or container security context.",
		Why:          "Root users, privileged containers, host mounts, and auto-mounted service account tokens increase blast radius.",
		Abuse:        "An attacker who exploits the workload can access host paths, the node network, or the Kubernetes API.",
		Fix:          "Set runAsNonRoot, allowPrivilegeEscalation false, read-only filesystems, disable token automount, and remove host mounts.",
		Verification: "Apply the manifest to a test cluster or run kubectl auth can-i checks and confirm the securityContext values are present.",
		Variants: map[string]string{
			"yaml": "spec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 10001\n  containers:\n    - name: app\n      securityContext:\n        allowPrivilegeEscalation: false\n        privileged: false",
		},
	},
	"terraform": {
		What:         "The Terraform resource exposes data or network access too broadly or disables protection.",
		Why:          "Public buckets, open ingress, wildcard IAM policies, and disabled encryption create direct exposure.",
		Abuse:        "An attacker reads or modifies public storage, connects to administrative ports, or uses over-broad IAM credentials.",
		Fix:          "Restrict network ranges, enable public access blocks and encryption, and scope IAM actions and resources.",
		Verification: "Run terraform plan and inspect the rendered resource attributes, then verify with cloud provider policy checks.",
		Variants: map[string]string{
			"hcl": "resource \"aws_s3_bucket_public_access_block\" \"this\" {\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}",
		},
	},
	"github_actions": {
		What:         "The workflow can be influenced by untrusted event data or over-privileged credentials.",
		Why:          "Script injection, pull_request_target, unpinned actions, and write-all permissions can give attackers code execution with secrets.",
		Abuse:        "An attacker opens a pull request or issue with a crafted title that injects shell commands into the workflow run.",
		Fix:          "Pass event data through environment variables, pin actions to commit SHAs, avoid pull_request_target with untrusted code, and set least-privilege permissions.",
		Verification: "Run the workflow with a test event containing shell metacharacters and confirm they are quoted and not executed.",
		Variants: map[string]string{
			"yaml": "permissions:\n  contents: read\nenv:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo \"$TITLE\"",
		},
	},
}

func lookupTemplate(f *model.Finding) (Template, bool) {
	if t, ok := templates[f.Category]; ok {
		return t, true
	}
	if f.Engine == model.EngineSAST {
		for _, r := range sast.AllRules() {
			if r.ID == f.RuleID || r.Category == f.Category {
				return Template{
					What: r.Description, Why: r.Description, Abuse: r.Impact,
					Fix: r.Remediation, Verification: "Re-run the scan and confirm the finding is resolved.",
				}, true
			}
		}
	}
	return Template{}, false
}

func languageKey(f *model.Finding) string {
	lang := fileutil.LanguageFor(f.Location.File)
	if lang == "javascript" {
		// keep javascript, framework variants are mapped via content hints
	}
	return lang
}

func variantFor(t Template, f *model.Finding, lang string) string {
	if len(t.Variants) == 0 {
		return ""
	}
	content := strings.ToLower(f.Code + " " + f.Source + " " + f.Description)
	if lang == "python" {
		if strings.Contains(content, "flask") || strings.Contains(content, "render_template") || strings.Contains(content, "request.") {
			if v := t.Variants["flask"]; v != "" {
				return v
			}
		}
		if strings.Contains(content, "django") || strings.Contains(content, "objects.") || strings.Contains(content, "get_object_or_404") {
			if v := t.Variants["django"]; v != "" {
				return v
			}
		}
	}
	if lang == "javascript" {
		if strings.Contains(content, "express") || strings.Contains(content, "req.") || strings.Contains(content, "res.") {
			if v := t.Variants["express"]; v != "" {
				return v
			}
		}
	}
	if lang == "java" {
		if strings.Contains(content, "spring") || strings.Contains(content, "@") {
			if v := t.Variants["spring"]; v != "" {
				return v
			}
		}
	}
	if v := t.Variants[lang]; v != "" {
		return v
	}
	if v := t.Variants["generic"]; v != "" {
		return v
	}
	return ""
}

// Generate fills remediation guidance and deterministic patch suggestions.
func Generate(f *model.Finding, root string) {
	if f == nil {
		return
	}
	// AI review findings already carry a fix grounded in the exact code.
	// Keep that fix instead of replacing it with a generic pattern template.
	if f.Engine == model.EngineAI && strings.TrimSpace(f.Remediation) != "" {
		f.Remediation = strings.TrimSpace(f.Remediation) + "\n\nVerification steps:\n1. Apply the fix in a branch and review the diff.\n2. Re-run the scan and confirm this finding is no longer reported.\n"
		return
	}
	tpl, ok := lookupTemplate(f)
	lang := languageKey(f)
	fix := f.FixExample
	if fix == "" {
		fix = variantFor(tpl, f, lang)
	}
	if fix == "" && ok && len(tpl.Variants) > 0 {
		for _, v := range tpl.Variants {
			if v != "" {
				fix = v
				break
			}
		}
	}
	if fix == "" {
		fix = f.FixExample
	}
	if fix != "" && f.FixExample == "" {
		f.FixExample = fix
	}
	what := tpl.What
	if what == "" {
		what = f.Description
	}
	why := tpl.Why
	if why == "" {
		why = f.Description
	}
	abuse := tpl.Abuse
	if abuse == "" {
		abuse = f.Impact
	}
	exactFix := tpl.Fix
	if exactFix == "" {
		exactFix = f.Remediation
	}
	verification := tpl.Verification
	if verification == "" {
		verification = "Re-run the scan and confirm this finding is no longer reported. Add a regression test for the fixed path."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "What is wrong:\n%s\n\n", strings.TrimSpace(what))
	fmt.Fprintf(&b, "Why it matters:\n%s\n\n", strings.TrimSpace(why))
	fmt.Fprintf(&b, "Affected component:\n%s:%d (%s, rule %s)\n\n", f.Location.File, f.Location.Line, f.Engine, f.RuleID)
	fmt.Fprintf(&b, "Abuse scenario:\n%s\n\n", strings.TrimSpace(abuse))
	impact := f.Impact
	if impact == "" {
		impact = "Exploitation can compromise confidentiality, integrity, or availability of the application."
	}
	fmt.Fprintf(&b, "Impact:\n%s\n\n", strings.TrimSpace(impact))
	fmt.Fprintf(&b, "Exact fix:\n%s\n\n", strings.TrimSpace(exactFix))
	if fix != "" {
		blockLang := lang
		if blockLang == "" || blockLang == "text" {
			blockLang = "text"
		}
		fmt.Fprintf(&b, "Corrected code example:\n```%s\n%s\n```\n\n", blockLang, strings.TrimSpace(fix))
	}
	refs := append([]string{}, f.References...)
	for _, c := range f.CWEs {
		found := false
		for _, r := range refs {
			if strings.Contains(r, c) {
				found = true
				break
			}
		}
		if !found {
			refs = append(refs, c)
		}
	}
	if f.OWASP != "" {
		found := false
		for _, r := range refs {
			if strings.Contains(r, f.OWASP) {
				found = true
				break
			}
		}
		if !found {
			refs = append(refs, f.OWASP)
		}
	}
	if len(refs) > 0 {
		b.WriteString("References:\n")
		for _, r := range refs {
			fmt.Fprintf(&b, "- %s\n", r)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Verification steps:\n1. Apply the change in a branch and review the diff.\n2. %s\n3. Re-run the scanner and confirm this finding is resolved.\n", strings.TrimSpace(verification))
	f.Remediation = b.String()
	if f.References == nil {
		f.References = refs
	}
	// Deterministic patch suggestions.
	if f.Patch == nil || !f.Patch.Available {
		if patch := buildPatch(f, root, lang); patch != nil {
			f.Patch = patch
		}
	}
}

func GenerateAll(findings []model.Finding, root string) {
	for i := range findings {
		Generate(&findings[i], root)
	}
}

func buildPatch(f *model.Finding, root, lang string) *model.Patch {
	if root == "" || f.Location.File == "" || f.Location.Line < 1 {
		return nil
	}
	abs := filepath.Join(root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil
	}
	lines := fileutil.SplitLines(string(data))
	if f.Location.Line > len(lines) {
		return nil
	}
	oldLine := lines[f.Location.Line-1]
	newLine := ""
	summary := ""
	switch {
	case f.Engine == model.EngineSecrets:
		newLine, summary = secretPatchLine(f, oldLine, lang)
	case f.RuleID == "SAST-JWT":
		newLine, summary = jwtPatchLine(oldLine)
	case f.Category == "sql_injection":
		newLine, summary = sqlPatchLine(oldLine, lang)
	case f.Category == "insecure_deserialization":
		newLine, summary = deserPatchLine(oldLine, lang)
	}
	if newLine == "" || newLine == oldLine {
		return nil
	}
	diffLines := lines
	if f.Engine == model.EngineSecrets {
		diffLines = append([]string{}, lines...)
		diffLines[f.Location.Line-1] = secrets.RedactLine(lines[f.Location.Line-1])
	}
	diff := unifiedDiff(f.Location.File, diffLines, f.Location.Line, newLine)
	if diff == "" {
		return nil
	}
	return &model.Patch{Available: true, Diff: diff, Summary: summary}
}

func secretPatchLine(f *model.Finding, oldLine, lang string) (string, string) {
	envVar := metaString(f.Metadata, "env_var")
	if envVar == "" {
		envVar = "APP_SECRET"
	}
	variable := metaString(f.Metadata, "variable")
	indent := leadingWhitespace(oldLine)
	// Use the redacted line in the diff so raw secret material is not stored.
	redactedOld := secrets.RedactLine(oldLine)
	_ = redactedOld
	_ = variable
	_ = indent
	// We build the new line from the redacted template, not the raw value.
	switch lang {
	case "python":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%s%s = os.environ[%q]", indent, variable, envVar), "Replace hardcoded secret with environment variable lookup (secret value redacted in diff)"
	case "javascript":
		if variable == "" {
			return "", ""
		}
		decl := "const"
		if regexp.MustCompile(`\b(let|var)\s+` + regexp.QuoteMeta(variable)).MatchString(oldLine) {
			decl = regexp.MustCompile(`\b(let|var)\s+` + regexp.QuoteMeta(variable)).FindStringSubmatch(oldLine)[1]
		}
		return fmt.Sprintf("%s%s %s = process.env.%s;", indent, decl, variable, envVar), "Replace hardcoded secret with process.env lookup (secret value redacted in diff)"
	case "php":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%s$%s = getenv('%s');", indent, variable, envVar), "Replace hardcoded secret with getenv lookup (secret value redacted in diff)"
	case "go":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%s%s := os.Getenv(%q)", indent, variable, envVar), "Replace hardcoded secret with os.Getenv lookup (secret value redacted in diff)"
	case "ruby":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%s%s = ENV[%q]", indent, variable, envVar), "Replace hardcoded secret with ENV lookup (secret value redacted in diff)"
	case "csharp":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%svar %s = Environment.GetEnvironmentVariable(\"%s\");", indent, variable, envVar), "Replace hardcoded secret with environment variable lookup (secret value redacted in diff)"
	case "java":
		if variable == "" {
			return "", ""
		}
		return fmt.Sprintf("%sString %s = System.getenv(\"%s\");", indent, variable, envVar), "Replace hardcoded secret with System.getenv lookup (secret value redacted in diff)"
	}
	return "", ""
}

func jwtPatchLine(oldLine string) (string, string) {
	newLine := oldLine
	changed := false
	if regexp.MustCompile(`(?i)verify_signature\s*["']?\s*[:=]\s*false`).MatchString(newLine) {
		newLine = regexp.MustCompile(`(?i)(verify_signature\s*["']?\s*[:=]\s*)false`).ReplaceAllString(newLine, "${1}True")
		changed = true
	}
	if regexp.MustCompile(`(?i)verify\s*=\s*false`).MatchString(newLine) {
		newLine = regexp.MustCompile(`(?i)(verify\s*=\s*)false`).ReplaceAllString(newLine, "${1}True")
		changed = true
	}
	if regexp.MustCompile(`(?i)(algorithms\s*[:=]\s*\[[^\]]*)["']none["']`).MatchString(newLine) {
		newLine = regexp.MustCompile(`(?i)(algorithms\s*[:=]\s*\[[^\]]*)["']none["']`).ReplaceAllString(newLine, `${1}"RS256"`)
		changed = true
	}
	if !changed {
		return "", ""
	}
	return newLine, "Enable JWT signature verification and use an explicit signing algorithm"
}

func sqlPatchLine(oldLine, lang string) (string, string) {
	switch lang {
	case "python":
		// f-string inside execute: cursor.execute(f"SELECT ... {expr}")
		reF := regexp.MustCompile(`^(\s*.*execute\s*\(\s*)f(["'])(.*?)(?:["\'])\s*\)\s*$`)
		if m := reF.FindStringSubmatch(oldLine); m != nil {
			query := m[3]
			exprs := []string{}
			reExpr := regexp.MustCompile(`\{([^{}]+)\}`)
			for _, em := range reExpr.FindAllStringSubmatch(query, -1) {
				exprs = append(exprs, strings.TrimSpace(em[1]))
			}
			if len(exprs) > 0 {
				query = reExpr.ReplaceAllString(query, "%s")
				newLine := fmt.Sprintf("%s\"%s\", (%s))", m[1], query, strings.Join(exprs, ", "))
				return newLine, "Convert SQL f-string to a parameterized query"
			}
		}
		// % formatting: cursor.execute("... %s" % user_id)
		rePct := regexp.MustCompile(`^(\s*.*execute\s*\(\s*)(["'])(.*?)(?:["\'])\s*%\s*(.+)\)\s*$`)
		if m := rePct.FindStringSubmatch(oldLine); m != nil {
			expr := strings.TrimSpace(m[4])
			expr = strings.TrimSuffix(strings.TrimPrefix(expr, "("), ")")
			newLine := fmt.Sprintf("%s%s%s%s, (%s))", m[1], m[2], m[3], m[2], expr)
			return newLine, "Convert percent-formatted SQL to a parameterized query"
		}
		// concatenation: cursor.execute("..." + var)
		reConcat := regexp.MustCompile(`^(\s*.*execute\s*\(\s*)(["'])(.*?)(?:["\'])\s*\+\s*(.+)\)\s*$`)
		if m := reConcat.FindStringSubmatch(oldLine); m != nil {
			expr := strings.TrimSpace(m[4])
			query := strings.TrimRight(m[3], " ") + " %s"
			newLine := fmt.Sprintf("%s%s%s%s, (%s,))", m[1], m[2], query, m[2], expr)
			return newLine, "Convert concatenated SQL to a parameterized query"
		}
	case "javascript":
		// template literal in db.query(`... ${x}`)
		reTpl := regexp.MustCompile("^(\\s*.*query\\s*\\(\\s*)`([^`]*)`\\s*\\)\\s*$")
		if m := reTpl.FindStringSubmatch(oldLine); m != nil {
			query := m[2]
			exprs := []string{}
			reExpr := regexp.MustCompile(`\$\{([^{}]+)\}`)
			for _, em := range reExpr.FindAllStringSubmatch(query, -1) {
				exprs = append(exprs, strings.TrimSpace(em[1]))
			}
			if len(exprs) > 0 {
				query = reExpr.ReplaceAllString(query, "?")
				newLine := fmt.Sprintf("%s\"%s\", [%s]);", m[1], query, strings.Join(exprs, ", "))
				return newLine, "Convert SQL template literal to a parameterized query"
			}
		}
		reConcat := regexp.MustCompile(`^(\s*.*query\s*\(\s*)(["'])(.*?)(?:["\'])\s*\+\s*(.+)\)\s*;?\s*$`)
		if m := reConcat.FindStringSubmatch(oldLine); m != nil {
			expr := strings.TrimSpace(m[4])
			query := strings.TrimRight(m[3], " ") + " ?"
			newLine := fmt.Sprintf("%s\"%s\", [%s]);", m[1], query, expr)
			return newLine, "Convert concatenated SQL to a parameterized query"
		}
	}
	return "", ""
}

func deserPatchLine(oldLine, lang string) (string, string) {
	if lang == "python" {
		if regexp.MustCompile(`\byaml\.load\s*\(`).MatchString(oldLine) && !strings.Contains(oldLine, "SafeLoader") {
			newLine := regexp.MustCompile(`\byaml\.load\s*\(`).ReplaceAllString(oldLine, "yaml.safe_load(")
			// Remove a trailing second argument if it was a Loader.
			newLine = regexp.MustCompile(`,\s*Loader\s*=\s*[\w.]+`).ReplaceAllString(newLine, "")
			return newLine, "Replace yaml.load with yaml.safe_load"
		}
	}
	return "", ""
}

func unifiedDiff(file string, lines []string, lineNo int, newLine string) string {
	if lineNo < 1 || lineNo > len(lines) {
		return ""
	}
	const context = 3
	start := lineNo - context
	if start < 1 {
		start = 1
	}
	end := lineNo + context
	if end > len(lines) {
		end = len(lines)
	}
	oldCount := end - start + 1
	newCount := oldCount
	var b strings.Builder
	rel := filepath.ToSlash(file)
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", rel, rel)
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", start, oldCount, start, newCount)
	for i := start; i <= end; i++ {
		if i == lineNo {
			fmt.Fprintf(&b, "-%s\n", lines[i-1])
			fmt.Fprintf(&b, "+%s\n", newLine)
		} else {
			fmt.Fprintf(&b, " %s\n", lines[i-1])
		}
	}
	return b.String()
}

func leadingWhitespace(s string) string {
	for i, r := range s {
		if r != ' ' && r != '\t' {
			return s[:i]
		}
	}
	return ""
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
