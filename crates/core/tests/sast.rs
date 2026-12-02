//! Уязвимости в коде (SAST): для каждого правила — пример, где оно должно сработать, и безопасный вариант.

use repoguard_core::sast::scan_file;

fn rules(path: &str, code: &str) -> Vec<String> {
    scan_file(path, code).into_iter().map(|f| f.rule_id.trim_start_matches("repoguard-sast-").to_string()).collect()
}

fn has(path: &str, code: &str, rule: &str) {
    let found = rules(path, code);
    assert!(found.iter().any(|r| r == rule), "{rule} не найдено в {path}: {found:?}\n{code}");
}

fn clean(path: &str, code: &str) {
    let found = rules(path, code);
    assert!(found.is_empty(), "ложное срабатывание в {path}: {found:?}\n{code}");
}

#[test]
fn sql_injection() {
    has("routes/users.js", "app.get('/u', (req, res) => {\n  db.query(\"SELECT * FROM users WHERE id = \" + req.query.id);\n});", "sql-injection");
    has("routes/users.js", "router.get('/u', async (req, res) => {\n  const id = req.params.id;\n  await pool.query(`SELECT * FROM users WHERE id = ${id}`);\n});", "sql-injection");
    has("app.py", "@app.route('/u')\ndef user():\n    name = request.args.get('name')\n    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n", "sql-injection");
    has("index.php", "<?php\n$id = $_GET['id'];\n$r = mysqli_query($conn, \"SELECT * FROM users WHERE id = $id\");\n", "sql-injection");
    has("UserController.java", "public List<User> find(@RequestParam String name) {\n    String q = \"select * from users where name = '\" + name + \"'\";\n    return jdbcTemplate.queryForList(q);\n}", "sql-injection");

    clean("routes/users.js", "app.get('/u', (req, res) => {\n  db.query('SELECT * FROM users WHERE id = ?', [req.query.id]);\n});");
    clean("routes/users.js", "router.get('/u', async (req, res) => {\n  await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);\n});");
    clean("app.py", "@app.route('/u')\ndef user():\n    cur.execute('SELECT * FROM users WHERE name = %s', (request.args['name'],))\n");
    // Склейка без данных пользователя — не инъекция
    clean("db.js", "function count(table) {\n  return db.query('SELECT COUNT(*) FROM ' + TABLES[table]);\n}");
    // SQLModel/SQLAlchemy: session.exec принимает объект запроса
    clean("api/users.py", "@router.get('/{user_id}')\ndef read(user_id: int, session: Session):\n    statement = select(User).where(User.id == user_id)\n    return session.exec(statement).first()\n");
}

#[test]
fn nosql_injection() {
    has("routes/login.js", "app.post('/login', (req, res) => {\n  User.findOne({ username: req.body.username, password: req.body.password }, cb);\n});", "nosql-injection");
    has("routes/search.js", "app.get('/s', (req, res) => {\n  Item.find(req.query, cb);\n});", "nosql-injection");
    has("dao.js", "function search(userId) {\n  return { $where: `this.userId == ${userId}` };\n}", "nosql-injection");

    clean("routes/login.js", "app.post('/login', (req, res) => {\n  User.findOne({ username: String(req.body.username) }, cb);\n});");
    clean("dao.js", "function search(userId) {\n  return col.find({ userId: { $eq: userId } });\n}");
}

#[test]
fn command_and_code_injection() {
    has("routes/img.js", "app.post('/img', (req, res) => {\n  const url = req.body.url;\n  exec('identify ' + url, cb);\n});", "command-injection");
    has("tools.py", "@app.route('/ping')\ndef ping():\n    host = request.args['host']\n    os.system('ping -c 1 ' + host)\n", "command-injection");
    has("run.php", "<?php\nshell_exec('ls ' . $_GET['dir']);\n", "command-injection");
    has("routes/calc.js", "app.post('/calc', (req, res) => {\n  const r = eval(req.body.expr);\n});", "code-injection");
    has("calc.js", "app.post('/f', (req, res) => {\n  const fn = new Function('x', req.body.code);\n});", "code-injection");

    clean("routes/img.js", "app.post('/img', (req, res) => {\n  execFile('identify', [req.body.url], cb);\n});");
    clean("build.js", "exec('npm run build', cb);");
    clean("tools.py", "subprocess.run(['ping', '-c', '1', host])\n");
    clean("parse.js", "const m = /a(b)/.exec(req.body.text);");
    clean("api.py", "@router.get('/u/{id}')\ndef read(id: int, session: Session):\n    return session.exec(select(User)).all()\n");
}

#[test]
fn template_injection_and_xss() {
    has("app.py", "@app.route('/hello')\ndef hello():\n    name = request.args.get('name')\n    return render_template_string('Hello ' + name)\n", "ssti");
    has("public/app.js", "const q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('out').innerHTML = q;", "xss");
    has("routes/hello.js", "app.get('/hello', (req, res) => {\n  res.send(`<h1>Hello ${req.query.name}</h1>`);\n});", "xss");
    has("hello.php", "<?php\necho \"Hello \" . $_GET['name'];\n", "xss");
    has("views/profile.ejs", "<div><%- user.bio %></div>", "unescaped-template");
    has("templates/post.html", "<div>{{ post.body|safe }}</div>", "unescaped-template");
    has("src/Post.tsx", "export function Post({ html }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}", "unescaped-template");
    has("src/Post.vue", "<template><div v-html=\"post.body\"></div></template>", "unescaped-template");
    has("server.js", "swig.setDefaults({ autoescape: false });", "unescaped-template");

    clean("public/app.js", "const q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('out').textContent = q;");
    clean("public/app.js", "el.innerHTML = DOMPurify.sanitize(location.hash);");
    clean("views/profile.ejs", "<div><%= user.bio %></div>\n<%- include('footer') %>");
    clean("views/layout.ejs", "<body><%- body %></body>");
    clean("templates/post.html", "<div>{{ post.body }}</div>");
    clean("hello.php", "<?php\necho 'Hello ' . htmlspecialchars($_GET['name']);\n");
    clean("src/Post.tsx", "export function Post({ text }) {\n  return <div>{text}</div>;\n}");
}

#[test]
fn path_traversal_ssrf_redirect() {
    has("routes/files.js", "app.get('/file', (req, res) => {\n  res.sendFile(__dirname + '/uploads/' + req.query.name);\n});", "path-traversal");
    has("files.py", "@app.route('/f')\ndef f():\n    return open('/data/' + request.args['p']).read()\n", "path-traversal");
    has("page.php", "<?php\ninclude($_GET['page'] . '.php');\n", "file-inclusion");
    has("routes/proxy.js", "app.get('/proxy', async (req, res) => {\n  const r = await axios.get(req.query.url);\n});", "ssrf");
    has("proxy.py", "@app.route('/p')\ndef p():\n    return requests.get(request.args['url']).text\n", "ssrf");
    has("routes/out.js", "app.get('/out', (req, res) => {\n  res.redirect(req.query.next);\n});", "open-redirect");
    has("Files.java", "public byte[] read(@RequestParam String name) throws IOException {\n    return Files.readAllBytes(Paths.get(\"/data\", name));\n}", "path-traversal");

    clean("routes/files.js", "app.get('/file', (req, res) => {\n  res.sendFile(path.join(DIR, path.basename(req.query.name)));\n});");
    clean("files.py", "@app.route('/f')\ndef f():\n    return send_from_directory(UPLOADS, secure_filename(request.args['p']))\n");
    clean("config.js", "const cfg = fs.readFileSync(path.join(__dirname, 'config.json'));");
    clean("client.js", "const r = await fetch('/api/items');");
    clean("routes/out.js", "app.get('/out', (req, res) => {\n  res.redirect('/login');\n});");
    clean("views.py", "def logout(request):\n    nxt = request.GET.get('next')\n    if url_has_allowed_host_and_scheme(nxt, allowed_hosts=None):\n        return HttpResponseRedirect(nxt)\n");
    // Объявление метода с именем redirect — не перенаправление
    clean("Redirects.java", "public ResponseEntity<Void> redirect(@RequestParam String url) {\n    return ResponseEntity.ok().build();\n}");
}

#[test]
fn deserialization_and_crypto() {
    has("api.py", "@app.route('/load', methods=['POST'])\ndef load():\n    obj = pickle.loads(request.data)\n", "deserialization");
    has("load.php", "<?php\n$o = unserialize($_COOKIE['state']);\n", "deserialization");
    has("conf.py", "data = yaml.load(open('c.yml'))\n", "unsafe-yaml");
    has("client.js", "const agent = new https.Agent({ rejectUnauthorized: false });", "tls-verify-disabled");
    has("fetch.py", "requests.get(url, verify=False)\n", "tls-verify-disabled");
    has("auth.js", "const h = crypto.createHash('md5').update(password).digest('hex');", "weak-hash");
    has("token.js", "const resetToken = Math.random().toString(36).slice(2);", "insecure-random");
    has("enc.java", "Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");", "weak-cipher");
    has("enc.js", "const c = crypto.createCipher('aes-256-cbc', key);", "weak-cipher");
    has("auth.js", "jwt.verify(token, key, { algorithms: ['none', 'HS256'] });", "jwt-no-verify");
    has("auth.py", "claims = jwt.decode(token, options={'verify_signature': False})\n", "jwt-no-verify");

    clean("api.py", "obj = json.loads(request.data)\n");
    clean("load.php", "<?php\n$o = unserialize($data, ['allowed_classes' => false]);\n");
    clean("conf.py", "data = yaml.safe_load(open('c.yml'))\n");
    clean("auth.js", "const h = crypto.createHash('sha256').update(data).digest('hex');");
    clean("token.js", "const resetToken = crypto.randomBytes(32).toString('hex');\nconst x = Math.random() * width;");
    clean("enc.java", "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");");
    clean("auth.js", "jwt.verify(token, key, { algorithms: ['HS256'] });");
    clean("etag.py", "etag = hashlib.md5(body, usedforsecurity=False).hexdigest()\n");
}

#[test]
fn config_style_rules() {
    has("server.js", "app.use(cors({ origin: '*', credentials: true }));", "cors-any-origin");
    has("settings.py", "DEBUG = True\n", "debug-enabled");
    has("app.py", "if __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n", "debug-enabled");
    has("routes/users.js", "app.post('/users', async (req, res) => {\n  const u = await User.create(req.body);\n});", "mass-assignment");
    has("routes/msg.js", "app.post('/m', (req, res) => {\n  _.merge(message, req.body.message);\n});", "prototype-pollution");
    has("search.js", "app.get('/s', (req, res) => {\n  const re = new RegExp(req.query.q);\n});", "regex-injection");

    clean("server.js", "app.use(cors({ origin: ['https://example.com'], credentials: true }));");
    clean("settings.py", "DEBUG = os.environ.get('DEBUG') == '1'\n");
    clean("routes/users.js", "app.post('/users', async (req, res) => {\n  const { name, email } = req.body;\n  const u = await User.create({ name, email });\n});");
    clean("search.js", "app.get('/s', (req, res) => {\n  const re = new RegExp(escapeRegExp(req.query.q));\n  const fixed = new RegExp('^a+$');\n});");
}

#[test]
fn where_rules_do_not_apply() {
    let vuln = "app.get('/x', (req, res) => {\n  eval(req.query.code);\n});";
    has("routes/x.js", vuln, "code-injection");
    // Тесты, примеры, документация, сторонний и собранный код
    clean("test/x.test.js", vuln);
    clean("examples/x.js", vuln);
    clean("docs/x.js", vuln);
    clean("node_modules/lib/x.js", vuln);
    clean("vendor/lib/x.js", vuln);
    clean("dist/x.js", vuln);
    clean("public/x.min.js", vuln);
    // Комментарии и пометки разработчика
    clean("routes/x.js", "// eval(req.query.code)\n# os.system(request.args['c'])");
    clean("routes/x.js", "app.get('/x', (req, res) => {\n  eval(req.query.code); // repoguard:allow — песочница\n});");
    clean("x.py", "@app.route('/x')\ndef x():\n    os.system(request.args['c'])  # nosec\n");
    // Языки, которые правила не разбирают
    clean("src/main.rs", "fn main() { let q = req.query.id; db.query(\"SELECT \" + q); }");
}

#[test]
fn taint_does_not_leak_between_functions() {
    let code = "app.get('/a', (req, res) => {\n  const url = req.query.url;\n  res.json({ url });\n});\nfunction go(url) {\n  return res.redirect(url);\n}";
    clean("routes/a.js", code);
}

#[test]
fn snippet_is_shown_and_secrets_masked() {
    // Фейковый ключ собирается во время теста, чтобы его не было в исходниках целиком
    let key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    let code = format!("app.get('/x', (req, res) => {{\n  db.query(\"SELECT * FROM t WHERE k = '{key}' AND id = \" + req.query.id);\n}});");
    let f = &scan_file("routes/x.js", &code)[0];
    assert_eq!(f.kind, "code");
    assert_eq!(f.line, 2);
    assert!(f.masked_secret.contains("db.query"), "{}", f.masked_secret);
    assert!(!f.masked_secret.contains(&key), "длинные строки маскируются: {}", f.masked_secret);
    assert!(f.description.contains("CWE-89"));
    assert_eq!(repoguard_core::sast::title_ru(&f.rule_id), Some("SQL-инъекция"));
}

/// Ошибки, найденные проверкой на DVWA, dvna, juice-shop, railsgoat, govwa и fastapi.
#[test]
fn regressions_from_public_repos() {
    // Имя «грязной» переменной внутри строки — не данные пользователя (dvna: products → '/app/products')
    let found = rules("core/appHandler.js", "module.exports.bulkProducts = function (req, res) {\n  var products = serialize.unserialize(req.files.products.data.toString('utf8'));\n  res.redirect('/app/products');\n};");
    assert_eq!(found, ["deserialization"], "перенаправление на постоянный адрес — не уязвимость");
    // …а подстановка в шаблонной строке — данные
    has("core/appHandler.js", "module.exports.go = function (req, res) {\n  var next = req.query.next;\n  res.redirect(`${next}`);\n};", "open-redirect");
    has("index.php", "<?php\n$id = $_GET['id'];\n$q = \"SELECT name FROM users WHERE id = '$id'\";\n$r = mysqli_query($conn, $q);\n", "sql-injection");
    // Чтение тела запроса и файла по постоянному пути — не обход каталогов (DVWA, juice-shop)
    clean("api/Health.php", "<?php\n$input = (array) json_decode(file_get_contents('php://input'), TRUE);\n");
    clean("routes/snippets.ts", "export const serve = () => (req: Request, res: Response) => {\n  const id = req.params.id;\n  const info = yaml.load(fs.readFileSync('./data/static/challenges.yml', 'utf8'));\n};");
    has("routes/keys.ts", "export const serve = () => (req: Request, res: Response) => {\n  const file = req.params.file;\n  res.sendFile(path.resolve('encryptionkeys/', file));\n};", "path-traversal");
    // `item.update(...)` — не запрос к базе (fastapi)
    clean("app/items.py", "@app.get('/items/{item_id}')\nasync def read(item_id: str, q: str | None = None):\n    item = {'item_id': item_id}\n    item.update({'q': q})\n    return item\n");
    has("app/items.py", "@app.get('/items/{item_id}')\nasync def read(item_id: str):\n    user_db.execute(\"SELECT * FROM items WHERE id = '%s'\" % item_id)\n", "sql-injection");
    // Sequelize экранирует значения в where (juice-shop)
    clean("routes/address.ts", "export function getAddress () {\n  return async (req: Request, res: Response) => {\n    const address = await AddressModel.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })\n  }\n}");
    // ActiveRecord: `#{}` в условии (railsgoat)
    has("app/controllers/users_controller.rb", "def update\n  user = User.where(\"id = '#{params[:user][:id]}'\")[0]\nend\n", "sql-injection");
    clean("app/controllers/users_controller.rb", "def update\n  user = User.where(id: params[:user][:id]).first\nend\n");
    // Ruby: класс из параметров (railsgoat)
    has("app/controllers/mobile_controller.rb", "def index\n  model = params[:class].classify.constantize\nend\n", "unsafe-reflection");
    clean("app/controllers/mobile_controller.rb", "def index\n  model = ALLOWED.fetch(params[:class])\nend\n");
    // Ruby Hash#fetch и JS fetch() — разные вещи
    has("routes/proxy.js", "app.get('/p', async (req, res) => {
  const r = await fetch(req.query.url);
});", "ssrf");
    // Go: template.HTML из запроса (govwa)
    has("xss/xss.go", "func Search(w http.ResponseWriter, r *http.Request) {\n\tterm := r.FormValue(\"term\")\n\tvalue := fmt.Sprintf(\"%s\", term)\n\tdata[\"value\"] = template.HTML(value)\n}", "xss");
    clean("user/user.go", "func Login(w http.ResponseWriter, r *http.Request) {\n\tdata[\"message\"] = template.HTML(\"<div class=alert>Empty</div>\")\n}");
    // XXE (dvna)
    has("core/appHandler.js", "module.exports.bulk = function (req, res) {\n  var p = libxmljs.parseXmlString(req.files.products.data.toString('utf8'), {noent:true,noblanks:true});\n};", "xxe");
    clean("core/appHandler.js", "module.exports.bulk = function (req, res) {\n  var p = libxmljs.parseXmlString(req.files.products.data.toString('utf8'), {noblanks:true});\n};");
    // YAML из запроса — High; свой конфиг в служебном скрипте — только Low (fastapi scripts/docs.py)
    let f = scan_file("app/app.py", "@app.route('/yaml', methods=['POST'])\ndef load_yaml():\n    file_path = request.form['path']\n    with open(file_path, 'r') as yfile:\n        y = yfile.read()\n    ydata = yaml.load(y)\n");
    assert!(f.iter().any(|f| f.rule_id == "repoguard-sast-unsafe-yaml" && f.severity == repoguard_core::Severity::High), "{f:?}");
    let f = scan_file("scripts/docs.py", "def get_config():\n    return yaml.unsafe_load(config_path.read_text(encoding='utf-8'))\n");
    assert!(f.iter().all(|f| f.severity == repoguard_core::Severity::Low) && !f.is_empty(), "{f:?}");
    // Примеры к документации — не код приложения (fastapi docs_src)
    clean("docs_src/query_params/tutorial003.py", "@app.get('/items/{item_id}')\nasync def read(item_id: str):\n    cur.execute(f\"SELECT * FROM items WHERE id = '{item_id}'\")\n");
}

#[test]
fn every_rule_has_texts() {
    for id in ["sql-injection", "nosql-injection", "command-injection", "code-injection", "ssti", "xss", "unescaped-template",
               "path-traversal", "file-inclusion", "ssrf", "open-redirect", "deserialization", "unsafe-yaml", "tls-verify-disabled",
               "weak-hash", "insecure-random", "weak-cipher", "jwt-no-verify", "cors-any-origin", "debug-enabled", "mass-assignment",
               "prototype-pollution", "regex-injection", "archive-traversal", "world-writable", "ssh-host-key-disabled", "weak-tls"] {
        let id = format!("repoguard-sast-{id}");
        assert!(repoguard_core::sast::title_ru(&id).is_some(), "{id}");
        assert!(repoguard_core::sast::cwe(&id).is_some_and(|c| c.starts_with("CWE-")), "{id}");
    }
}
