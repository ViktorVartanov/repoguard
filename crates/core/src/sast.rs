//! Уязвимости в самом коде (SAST): SQL-инъекции, XSS, выполнение команд, eval, обход путей,
//! SSRF, небезопасная десериализация, отключённое экранирование, слабая криптография.
//!
//! Это не полноценный анализатор потоков данных, а быстрые правила по строкам с простым
//! отслеживанием «грязных» переменных внутри файла: значение из запроса пользователя
//! (`req.query`, `request.args`, `$_GET`, `@RequestParam`) → переменная → опасный вызов.
//! Опасный вызов без данных пользователя (eval строки-константы, запрос без склейки)
//! не считается уязвимостью — так меньше ложных срабатываний.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};

use crate::model::{Finding, GitStatus, Location, Severity};
use crate::util::fingerprint;

/// Вид находки: уязвимость в коде (у секретов `kind` пустой, у ошибок настройки — `config`).
pub const KIND: &str = "code";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Js,
    Py,
    Php,
    Java,
    Ruby,
    Go,
    /// Шаблоны HTML (EJS, Handlebars, Jinja, Vue, Angular): только проверка экранирования
    Template,
}

pub fn lang_of(path: &str) -> Option<Lang> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name.ends_with(".min.js") || name.ends_with(".bundle.js") || name.ends_with(".d.ts") {
        return None;
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    Some(match ext {
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => Lang::Js,
        "py" => Lang::Py,
        "php" | "phtml" => Lang::Php,
        "java" | "kt" => Lang::Java,
        "rb" => Lang::Ruby,
        "go" => Lang::Go,
        "ejs" | "hbs" | "handlebars" | "html" | "htm" | "jinja" | "jinja2" | "j2" | "njk" | "twig" | "erb" | "vue" | "svelte" => Lang::Template,
        _ => return None,
    })
}

/// Сторонний и собранный код: его уязвимости — дело библиотек (их проверяет блок зависимостей).
pub fn is_vendored(path: &str) -> bool {
    let lower = format!("/{}", path.to_ascii_lowercase());
    ["/node_modules/", "/vendor/", "/bower_components/", "/dist/", "/build/", "/.next/", "/out/", "/coverage/",
     "/site-packages/", "/.venv/", "/venv/", "/assets/vendor/", "/public/vendor/", "/third_party/", "/third-party/", "/target/"]
        .iter().any(|d| lower.contains(d))
}

struct Rule {
    id: &'static str,
    langs: &'static [Lang],
    /// Опасный вызов или конструкция
    sink: &'static str,
    /// Нужны данные пользователя в этой строке (прямо или через переменную)
    taint: bool,
    /// Нужна склейка строки (`+`, `${}`, f-строка, `%`, `.format`) — для SQL и команд
    dynamic: bool,
    /// Если в строке есть это — правило не срабатывает (безопасный вариант)
    unless: &'static str,
    severity: Severity,
    cwe: &'static str,
    title: &'static str,
    title_ru: &'static str,
    ru: &'static str,
    en: &'static str,
}

use Lang::*;

const SERVER: &[Lang] = &[Js, Py, Php, Java, Ruby, Go];

static RULES: &[Rule] = &[
    Rule {
        id: "repoguard-sast-sql-injection", langs: &[Ruby],
        sink: r#"\.(?:where|order|group|having|joins|select|pluck|find_by_sql|exists\?|count_by_sql|delete_all|update_all)\s*\(\s*"[^"]*#\{"#,
        taint: true, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-89",
        title: "SQL injection", title_ru: "SQL-инъекция",
        ru: "В условие ActiveRecord подставлены данные пользователя через `#{}`: так можно дописать свой SQL. Передавай значения отдельно: `where(id: params[:id])` или `where(\"id = ?\", params[:id])`.",
        en: "User input is interpolated into an ActiveRecord condition with `#{}`, so an attacker can append SQL. Pass values separately: `where(id: params[:id])` or `where(\"id = ?\", params[:id])`.",
    },
    Rule {
        id: "repoguard-sast-xss", langs: &[Go],
        sink: r#"\btemplate\.(?:HTML|JS|HTMLAttr|URL|JSStr|CSS)\s*\(\s*[^"`)\s]"#,
        taint: true, dynamic: false, unless: r"(?i)html\.EscapeString|template\.HTMLEscapeString|bluemonday|sanitize", severity: Severity::High, cwe: "CWE-79",
        title: "Cross-site scripting (XSS)", title_ru: "XSS: HTML из данных пользователя",
        ru: "`template.HTML(...)` отключает экранирование в html/template, а внутри — данные пользователя: в них можно передать `<script>`. Передавай в шаблон обычную строку — html/template экранирует её сам.",
        en: "`template.HTML(...)` disables html/template escaping and wraps user input, which may contain `<script>`. Pass a plain string to the template so html/template escapes it.",
    },
    Rule {
        id: "repoguard-sast-xxe", langs: &[Js, Py, Php, Java],
        sink: r"(?:\bnoent\s*:\s*true|\bLIBXML_NOENT\b|\bresolve_entities\s*=\s*True|setExpandEntityReferences\s*\(\s*true|IS_SUPPORTING_EXTERNAL_ENTITIES\s*,\s*(?:true|Boolean\.TRUE))",
        taint: false, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-611",
        title: "XML external entities (XXE) enabled", title_ru: "XXE: включены внешние сущности XML",
        ru: "Разбор XML с подстановкой внешних сущностей: в загруженный XML можно вписать `<!ENTITY x SYSTEM \"file:///etc/passwd\">` и прочитать файлы сервера. Убери `noent: true` / `LIBXML_NOENT` / `resolve_entities=True`.",
        en: "XML is parsed with external entities enabled: an uploaded XML can include `<!ENTITY x SYSTEM \"file:///etc/passwd\">` and read server files. Remove `noent: true` / `LIBXML_NOENT` / `resolve_entities=True`.",
    },
    Rule {
        id: "repoguard-sast-unsafe-reflection", langs: &[Ruby],
        sink: r"\bparams\[[^\]]+\](?:\[[^\]]+\])*(?:\.\w+)*\.(?:constantize|safe_constantize)\b|\b(?:send|public_send)\s*\(\s*params\[",
        taint: false, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-470",
        title: "Class or method chosen by user input", title_ru: "Класс или метод выбирается из запроса",
        ru: "Имя класса или метода берётся из параметров запроса: можно создать любой объект или вызвать любой метод приложения. Сверяй значение со списком разрешённых: `ALLOWED.fetch(params[:type])`.",
        en: "A class or method name comes from request parameters, so any object can be created or any method called. Check the value against an allow-list: `ALLOWED.fetch(params[:type])`.",
    },
    Rule {
        id: "repoguard-sast-sql-injection", langs: SERVER,
        sink: r#"(?i)["'`][^"'`]*\b(?:select\s[^"'`]*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|where\s+\w+\s*(?:=|like|in))\b"#,
        taint: true, dynamic: true, unless: "", severity: Severity::High, cwe: "CWE-89",
        title: "SQL injection", title_ru: "SQL-инъекция",
        ru: "Запрос к базе собирается из данных пользователя: подставив кавычку и свой SQL, можно прочитать или удалить чужие данные. Передавай значения параметрами (`?`, `$1`, `:name`) или через ORM, а не склейкой строки.",
        en: "The database query is built from user input: with a quote and some SQL an attacker can read or delete other people's data. Pass values as parameters (`?`, `$1`, `:name`) or through the ORM instead of concatenating strings.",
    },
    Rule {
        id: "repoguard-sast-sql-injection", langs: SERVER,
        sink: r"(?:(?:\b(?:\w*_)?(?i:cursor|cur|conn|connection|db|stmt|statement|database|pool|client|jdbcTemplate|knex|sequelize|entityManager|em|mysqli|pdo|sql)|\b\w*(?:Cursor|Conn|Connection|Db|DB|Stmt|Statement|Database|Pool|Client|Template|Knex|Sequelize|EntityManager|Mysqli|Pdo|Sql|SQL))(?:\.|->)(?i:query|execute|executemany|raw|executeQuery|executeUpdate|executeLargeUpdate|createQuery|createNativeQuery|queryForList|queryForObject|update)\s*\(|\b(?i:queryRaw\w*|executeRaw\w*|mysqli_query|mysql_query|pg_query)\s*\()",
        taint: true, dynamic: false, unless: r"(?i)\?\s*[,)'\x22`]|\$\d|:\w+\s*[,)'\x22`]|%s['\x22]\s*,|prepare|Prisma\.sql|sql`", severity: Severity::High, cwe: "CWE-89",
        title: "SQL injection", title_ru: "SQL-инъекция",
        ru: "В запрос к базе попадают данные пользователя без параметров. Передавай значения параметрами (`?`, `$1`, `:name`) или через ORM.",
        en: "User input reaches a database query without parameters. Pass values as query parameters (`?`, `$1`, `:name`) or through the ORM.",
    },
    Rule {
        id: "repoguard-sast-nosql-injection", langs: &[Js, Py],
        sink: r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|count|countDocuments|aggregate)\s*\(\s*(?:req\.(?:body|query)|request\.(?:json|args|get_json\(\)))\s*[,)]",
        taint: true, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-943",
        title: "NoSQL injection", title_ru: "NoSQL-инъекция",
        ru: "Объект из запроса уходит в фильтр MongoDB целиком: вместо строки можно прислать `{\"$ne\": null}` и обойти проверку пароля. Бери из запроса только нужные поля и приводи их к строке.",
        en: "A request object goes straight into a MongoDB filter: sending `{\"$ne\": null}` instead of a string bypasses the check. Pick only the fields you need and cast them to strings.",
    },
    Rule {
        id: "repoguard-sast-nosql-injection", langs: &[Js],
        sink: r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|deleteOne|countDocuments|exists)\s*\(\s*\{[^}]*:\s*req\.(?:body|query)\.\w+\s*[,}]",
        taint: false, dynamic: false, unless: r"String\(|toString\(|sanitize|parseInt\(|Number\(|\bwhere\s*:", severity: Severity::High, cwe: "CWE-943",
        title: "NoSQL injection", title_ru: "NoSQL-инъекция",
        ru: "Поле из запроса подставляется в фильтр MongoDB как есть: если прислать JSON `{\"$ne\": null}` вместо строки, проверка (например, пароля) пройдёт для любого пользователя. Приводи значения к строке (`String(req.body.x)`) или подключи express-mongo-sanitize.",
        en: "A request field goes into a MongoDB filter as is: sending JSON `{\"$ne\": null}` instead of a string makes the check (a password, say) pass for anyone. Cast values to strings (`String(req.body.x)`) or use express-mongo-sanitize.",
    },
    Rule {
        id: "repoguard-sast-nosql-injection", langs: &[Js, Py],
        sink: r"\$where\b",
        taint: false, dynamic: true, unless: "", severity: Severity::High, cwe: "CWE-943",
        title: "NoSQL injection", title_ru: "NoSQL-инъекция",
        ru: "Условие `$where` собирается из строки: MongoDB выполнит его как JavaScript, и подставленное значение может изменить запрос. Замени `$where` обычными операторами фильтра (`$eq`, `$gt`).",
        en: "A `$where` condition is built from a string: MongoDB runs it as JavaScript, so an injected value changes the query. Replace `$where` with regular filter operators (`$eq`, `$gt`).",
    },
    Rule {
        id: "repoguard-sast-prototype-pollution", langs: &[Js],
        sink: r"(?:\b_\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\(|\$\.extend\s*\(\s*true|\bdeepmerge\s*\(|\bmerge\s*\(\s*\w+\s*,\s*req\.)",
        taint: true, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-1321",
        title: "Prototype pollution", title_ru: "Загрязнение прототипа",
        ru: "Объект из запроса глубоко сливается с другим объектом: ключ `__proto__` в JSON добавит свойства всем объектам программы (например, `isAdmin: true`). Копируй только известные поля или отбрасывай ключи `__proto__`, `constructor`, `prototype`.",
        en: "A request object is deep-merged into another: a `__proto__` key in the JSON adds properties to every object in the program (`isAdmin: true`, say). Copy only known fields or drop `__proto__`, `constructor` and `prototype` keys.",
    },
    Rule {
        id: "repoguard-sast-command-injection", langs: SERVER,
        sink: r"(?:(?:^|[^.\w$])(?:exec|execSync)\s*\(|\b(?:child_process|cp|childProcess)\.(?:exec|execSync)\s*\(|\)\.exec(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true|\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(.*shell\s*=\s*True|\bcommands\.getoutput\s*\(|\b(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(|`[^`]*#\{|\bexec\.Command\s*\(\s*\x22(?:sh|bash|cmd)\x22)",
        taint: true, dynamic: false, unless: r"execFile\s*\(|shlex\.quote|escapeshellarg", severity: Severity::Critical, cwe: "CWE-78",
        title: "Command injection", title_ru: "Внедрение команд ОС",
        ru: "Команда для системы собирается из данных пользователя: через `;` или `&&` можно выполнить любую команду на сервере. Не вызывай оболочку: передавай программу и аргументы списком (`execFile`, `subprocess.run([...])`) и проверяй значения по белому списку.",
        en: "A shell command is built from user input: with `;` or `&&` anyone can run any command on the server. Don't use a shell: pass the program and arguments as a list (`execFile`, `subprocess.run([...])`) and validate values against an allowlist.",
    },
    Rule {
        id: "repoguard-sast-code-injection", langs: &[Js, Py, Php, Ruby],
        sink: r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bsetTimeout\s*\(\s*[^,()]*\+|\bsetInterval\s*\(\s*[^,()]*\+|\bvm\.runIn\w*\s*\(|\bexec\s*\(\s*(?:compile|request|input)|\bassert\s*\(\s*\$|\bcreate_function\s*\(|\binstance_eval\b|\bclass_eval\b)",
        taint: true, dynamic: false, unless: "", severity: Severity::Critical, cwe: "CWE-94",
        title: "Code injection (eval)", title_ru: "Выполнение кода из запроса (eval)",
        ru: "Данные пользователя выполняются как код (`eval`, `new Function`, `exec`): это полный доступ к серверу. Замени eval на разбор данных (`JSON.parse`, `int()`, `parseInt`) или на таблицу допустимых действий.",
        en: "User input is executed as code (`eval`, `new Function`, `exec`): this gives full control of the server. Replace eval with parsing (`JSON.parse`, `int()`, `parseInt`) or a table of allowed actions.",
    },
    Rule {
        id: "repoguard-sast-ssti", langs: &[Py, Js, Ruby, Php],
        sink: r"(?:render_template_string\s*\(|Template\s*\(\s*[^)]*\)\.render|jinja2\.Template\s*\(|ejs\.render\s*\(|pug\.render\s*\(|handlebars\.compile\s*\(|Handlebars\.compile\s*\(|nunjucks\.renderString\s*\(|ERB\.new\s*\(|\$twig->createTemplate\s*\()",
        taint: true, dynamic: false, unless: "", severity: Severity::Critical, cwe: "CWE-1336",
        title: "Server-side template injection", title_ru: "Внедрение в шаблон (SSTI)",
        ru: "Текст от пользователя становится шаблоном: через `{{ ... }}` можно выполнить код на сервере. Передавай пользовательские данные в шаблон как переменные, а сам шаблон храни в файле.",
        en: "User input becomes a template: `{{ ... }}` lets an attacker run code on the server. Pass user data into the template as variables and keep the template itself in a file.",
    },
    Rule {
        id: "repoguard-sast-xss", langs: &[Js],
        sink: r"(?:\.innerHTML\s*\+?=|\.outerHTML\s*\+?=|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\$\([^)]*\)\.(?:html|append|prepend|after|before)\s*\(|\bres\.(?:send|write|end)\s*\(\s*[`\x22'][^)]*(?:\$\{|\+))",
        taint: true, dynamic: false, unless: r"(?i)DOMPurify|sanitize|escape|encodeURIComponent|textContent", severity: Severity::High, cwe: "CWE-79",
        title: "Cross-site scripting (XSS)", title_ru: "XSS: HTML из данных пользователя",
        ru: "Данные пользователя вставляются в страницу как HTML: в них можно передать `<script>` и украсть сессию другого пользователя. Используй `textContent` / экранирование шаблонизатора или очищай HTML через DOMPurify.",
        en: "User input is inserted into the page as HTML: a `<script>` in it can steal another user's session. Use `textContent` / template escaping, or sanitize the HTML with DOMPurify.",
    },
    Rule {
        id: "repoguard-sast-xss", langs: &[Py, Php, Java, Ruby],
        sink: r"(?:\bMarkup\s*\(|\bmark_safe\s*\(|\bmake_response\s*\(\s*f?[\x22']|\bHttpResponse\s*\(\s*f?[\x22'][^)]*(?:\+|%|\{)|\becho\s+[^;]*\$_(?:GET|POST|REQUEST|COOKIE)|\bprint\s+[^;]*\$_(?:GET|POST|REQUEST)|getWriter\(\)\.(?:print|println|write)\s*\(|\.html_safe\b|\braw\s*\()",
        taint: true, dynamic: false, unless: r"(?i)htmlspecialchars|htmlentities|escape\(|bleach|sanitize|encodeForHTML", severity: Severity::High, cwe: "CWE-79",
        title: "Cross-site scripting (XSS)", title_ru: "XSS: HTML из данных пользователя",
        ru: "Данные пользователя попадают в ответ как HTML без экранирования: в них можно передать `<script>`. Экранируй вывод (`htmlspecialchars`, `escape`) или отдавай данные через шаблон с автоэкранированием.",
        en: "User input reaches the response as unescaped HTML, so a `<script>` can be injected. Escape the output (`htmlspecialchars`, `escape`) or render it through an auto-escaping template.",
    },
    Rule {
        id: "repoguard-sast-unescaped-template", langs: &[Template, Js],
        sink: r"(?:<%-[^%]*%>|\{\{\{[^}]*\}\}\}|\|\s*safe\b|\{%\s*autoescape\s+(?:false|off)\s*%\}|\bv-html\s*=|\{@html\s|\bdangerouslySetInnerHTML\s*=|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(|\bautoescape\s*:\s*false|\bescape\s*:\s*false|<%==|\bhtml_safe\b|\{!!\s)",
        taint: false, dynamic: false, unless: r"(?i)DOMPurify|sanitize|<%-\s*(?:include\b|body\b|partial\b)|\{\{\{\s*(?:body|yield|content)\s*\}\}\}", severity: Severity::Low, cwe: "CWE-79",
        title: "Output escaping disabled", title_ru: "Экранирование выключено",
        ru: "Здесь вывод в HTML не экранируется (`<%-`, `{{{ }}}`, `|safe`, `v-html`, `dangerouslySetInnerHTML`, `autoescape: false`). Если сюда может попасть текст от пользователя, это XSS. Используй экранирующий вывод (`<%=`, `{{ }}`) или очищай HTML через DOMPurify/bleach.",
        en: "Output is not HTML-escaped here (`<%-`, `{{{ }}}`, `|safe`, `v-html`, `dangerouslySetInnerHTML`, `autoescape: false`). If user text can reach it, this is XSS. Use escaped output (`<%=`, `{{ }}`) or sanitize with DOMPurify/bleach.",
    },
    Rule {
        id: "repoguard-sast-path-traversal", langs: SERVER,
        sink: r"(?:\b(?:fs\.)?(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|readdir)\s*\(|\bres\.(?:sendFile|download)\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bopen\s*\(|\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|file)\s*\(|\bnew\s+File(?:InputStream|Reader)?\s*\(|\bPaths\.get\s*\(|\bFile\.(?:read|open)\s*\(|\bos\.(?:Open|ReadFile)\s*\()",
        taint: true, dynamic: false, unless: r"(?i)path\.basename|secure_filename|basename\(|realpath|normalize\(.*startsWith|\.contains\(\s*\x22|php://input|(?:readFile\w*|createReadStream|file_get_contents|fopen|readfile|open|sendFile|send_file)\s*\(\s*['\x22`][^'\x22`$]*['\x22`]\s*[,)]", severity: Severity::High, cwe: "CWE-22",
        title: "Path traversal", title_ru: "Обход каталогов (path traversal)",
        ru: "Путь к файлу берётся из запроса: через `../` можно прочитать любой файл сервера (.env, ключи). Бери только имя файла (`path.basename`, `secure_filename`) и проверяй, что итоговый путь остаётся внутри нужной папки.",
        en: "The file path comes from the request: `../` lets anyone read any file on the server (.env, keys). Keep only the file name (`path.basename`, `secure_filename`) and check that the resolved path stays inside the intended folder.",
    },
    Rule {
        id: "repoguard-sast-file-inclusion", langs: &[Php],
        sink: r"\b(?:include|include_once|require|require_once)\s*\(?\s*[^;]*\$",
        taint: true, dynamic: false, unless: r"basename\(", severity: Severity::Critical, cwe: "CWE-98",
        title: "File inclusion", title_ru: "Подключение файла из запроса (LFI/RFI)",
        ru: "Подключаемый PHP-файл выбирается по данным пользователя: можно выполнить чужой код или прочитать файлы сервера. Используй таблицу допустимых страниц вместо имени из запроса.",
        en: "The included PHP file is chosen by user input: an attacker can run their own code or read server files. Use a table of allowed pages instead of a name from the request.",
    },
    Rule {
        id: "repoguard-sast-ssrf", langs: SERVER,
        sink: r"(?:(?:^|[^.\w$])fetch\s*\(|\bwindow\.fetch\s*\(|\b(?:axios(?:\.\w+)?|got(?:\.\w+)?|needle(?:\.\w+)?|superagent\.\w+|https?\.(?:get|request))\s*\(|\brequest\s*\(\s*(?:\{|[a-z])|\brequests\.(?:get|post|put|delete|head|request)\s*\(|\burllib\.request\.urlopen\s*\(|\burlopen\s*\(|\bhttpx\.\w+\s*\(|\bcurl_init\s*\(|\bfile_get_contents\s*\(\s*\$|new\s+URL\s*\([^)]*\)\.openConnection|\bRestTemplate\b.*\.(?:getFor\w+|exchange)\s*\(|\bhttp\.Get\s*\()",
        taint: true, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-918",
        title: "Server-side request forgery (SSRF)", title_ru: "Запрос сервера по адресу из запроса (SSRF)",
        ru: "Сервер делает запрос по адресу из данных пользователя: так можно достучаться до внутренних сервисов и метаданных облака (169.254.169.254). Разрешай только адреса из белого списка доменов.",
        en: "The server makes a request to an address taken from user input: this reaches internal services and cloud metadata (169.254.169.254). Allow only hosts from an allowlist.",
    },
    Rule {
        id: "repoguard-sast-open-redirect", langs: SERVER,
        sink: r"(?:\bres\.redirect\s*\(|\bredirect\s*\(|\bHttpResponseRedirect\s*\(|header\s*\(\s*[\x22']Location:|\bsendRedirect\s*\(|\bredirect_to\s*\(?\s*params\b|\bhttp\.Redirect\s*\()",
        taint: true, dynamic: false, unless: r"(?i)url_has_allowed_host|is_safe_url|startsWith\(\s*['\x22]/[^/]|\b(?:public|private|protected|function|def)\s|=\s*function\b", severity: Severity::Medium, cwe: "CWE-601",
        title: "Open redirect", title_ru: "Открытое перенаправление",
        ru: "Адрес перенаправления берётся из запроса: ссылку на твой сайт можно использовать для фишинга. Разрешай только относительные пути внутри сайта или адреса из белого списка.",
        en: "The redirect target comes from the request, so links to your site can be used for phishing. Allow only relative paths on your site or allowlisted hosts.",
    },
    Rule {
        id: "repoguard-sast-deserialization", langs: &[Py, Php, Js, Java, Ruby],
        sink: r"(?:\bpickle\.loads?\s*\(|\bcPickle\.loads?\s*\(|\bdill\.loads?\s*\(|\bmarshal\.loads\s*\(|\bshelve\.open\s*\(|\bunserialize\s*\(|\bserialize\.unserialize\s*\(|node-serialize|\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|\bMarshal\.load\s*\(|\bYAML\.load\s*\()",
        taint: true, dynamic: false, unless: r"allowed_classes\s*=>\s*false|safe_load", severity: Severity::Critical, cwe: "CWE-502",
        title: "Insecure deserialization", title_ru: "Небезопасная десериализация",
        ru: "Данные пользователя превращаются в объекты через pickle / unserialize / ObjectInputStream: специально собранная строка выполнит код на сервере. Используй JSON, а для YAML — `safe_load`.",
        en: "User data is deserialized with pickle / unserialize / ObjectInputStream: a crafted payload runs code on the server. Use JSON, and `safe_load` for YAML.",
    },
    Rule {
        id: "repoguard-sast-unsafe-yaml", langs: &[Py],
        sink: r"\byaml\.(?:load|load_all|unsafe_load)\s*\(",
        taint: true, dynamic: false, unless: r"SafeLoader|CSafeLoader|BaseLoader", severity: Severity::High, cwe: "CWE-502",
        title: "Unsafe YAML loading", title_ru: "Небезопасная загрузка YAML",
        ru: "`yaml.load` без `SafeLoader` создаёт любые объекты Python, а YAML приходит из запроса: так можно выполнить код на сервере. Используй `yaml.safe_load`.",
        en: "`yaml.load` without `SafeLoader` can construct arbitrary Python objects and the YAML comes from the request, so it can run code on the server. Use `yaml.safe_load`.",
    },
    // Тот же вызов, но откуда YAML — не видно (свой конфиг, служебный скрипт): только «проверь»
    Rule {
        id: "repoguard-sast-unsafe-yaml", langs: &[Py],
        sink: r"\byaml\.(?:load|load_all|unsafe_load)\s*\(",
        taint: false, dynamic: false, unless: r"SafeLoader|CSafeLoader|BaseLoader", severity: Severity::Low, cwe: "CWE-502",
        title: "Unsafe YAML loading", title_ru: "Небезопасная загрузка YAML",
        ru: "`yaml.load` без `SafeLoader` создаёт любые объекты Python: если YAML может прийти от пользователя, он выполнит код. Для своих файлов риск небольшой, но `yaml.safe_load` безопаснее.",
        en: "`yaml.load` without `SafeLoader` can construct arbitrary Python objects: if the YAML can come from a user, it will run code. For your own files the risk is small, but `yaml.safe_load` is safer.",
    },
    Rule {
        id: "repoguard-sast-tls-verify-disabled", langs: SERVER,
        sink: r"(?:\brejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\x22]?0|\bverify\s*=\s*False\b|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|\bInsecureSkipVerify\s*:\s*true|\bssl\._create_unverified_context\b|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|\bverify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE)",
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-295",
        title: "TLS certificate check disabled", title_ru: "Проверка сертификата TLS выключена",
        ru: "Проверка сертификата отключена: любой в той же сети может подменить сервер и читать трафик, включая пароли и токены. Убери отключение; для своего сертификата укажи его через `ca` / `verify=путь`.",
        en: "Certificate verification is off: anyone on the network can impersonate the server and read traffic, including passwords and tokens. Remove it; for a private CA pass it via `ca` / `verify=path`.",
    },
    Rule {
        id: "repoguard-sast-weak-hash", langs: SERVER,
        sink: r#"(?i)(?:createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\(|\b(?:md5|sha1)\s*\(\s*\$|MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"|Digest::(?:MD5|SHA1)|\bmd5\.(?:New|Sum)\b)"#,
        taint: false, dynamic: false, unless: r"(?i)usedforsecurity\s*=\s*False|etag|checksum|cache|fingerprint", severity: Severity::Low, cwe: "CWE-328",
        title: "Weak hash (MD5/SHA-1)", title_ru: "Слабый хэш (MD5/SHA-1)",
        ru: "MD5 и SHA-1 не годятся для паролей и подписей: их подбирают за секунды. Для паролей используй bcrypt, scrypt или Argon2, для целостности — SHA-256.",
        en: "MD5 and SHA-1 are unfit for passwords and signatures: they are cracked in seconds. Use bcrypt, scrypt or Argon2 for passwords and SHA-256 for integrity.",
    },
    Rule {
        id: "repoguard-sast-insecure-random", langs: &[Js, Py, Java, Php],
        sink: r"(?i)(?:token|secret|password|passwd|session|nonce|otp|reset|api_?key|salt)[^=\n]{0,40}=\s*[^;\n]*(?:Math\.random\s*\(|\brandom\.(?:random|randint|choice|choices)\s*\(|new\s+Random\s*\(|\b(?:rand|mt_rand)\s*\()",
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-338",
        title: "Predictable random value for a secret", title_ru: "Предсказуемое случайное число для секрета",
        ru: "Токен, пароль или код создаётся через `Math.random` / `random` — их можно предсказать. Используй `crypto.randomBytes` / `crypto.randomUUID`, `secrets.token_urlsafe`, `SecureRandom`, `random_bytes`.",
        en: "A token, password or code comes from `Math.random` / `random`, which is predictable. Use `crypto.randomBytes` / `crypto.randomUUID`, `secrets.token_urlsafe`, `SecureRandom` or `random_bytes`.",
    },
    Rule {
        id: "repoguard-sast-weak-cipher", langs: SERVER,
        sink: r#"(?i)(?:createCipher\s*\(|['"](?:des|des-ede|rc4|des-ede3|bf)(?:-\w+)?['"]|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|AES)(?:/ECB[^"]*)?"\s*\)|AES\.MODE_ECB|\bDES\.new\s*\(|\bARC4\.new\s*\()"#,
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-327",
        title: "Weak encryption", title_ru: "Слабое шифрование",
        ru: "Устаревший алгоритм или режим (DES, RC4, AES-ECB, `createCipher` без IV): зашифрованные данные можно восстановить. Используй AES-256-GCM со случайным IV (`createCipheriv`).",
        en: "Outdated algorithm or mode (DES, RC4, AES-ECB, `createCipher` without an IV): encrypted data can be recovered. Use AES-256-GCM with a random IV (`createCipheriv`).",
    },
    // Следующие четыре правила — по мотивам проверок bandit (B103, B202, B502–B504, B507) и
    // gosec (G106, G302/G306, G305, G402); регулярки и тексты свои.
    Rule {
        id: "repoguard-sast-archive-traversal", langs: &[Py],
        sink: r"(?:\b(?:tar\w*|tf)\.extractall\s*\(|\btarfile\.open\s*\([^)]*\)\s*\.extractall\s*\()",
        taint: false, dynamic: false, unless: r"\bfilter\s*=", severity: Severity::Medium, cwe: "CWE-22",
        title: "Archive extracted without a path check", title_ru: "Архив распаковывается без проверки путей",
        ru: "`tarfile.extractall` без `filter=` распакует файлы с путями вроде `../../etc/cron.d/x` или ссылками наружу: чужой архив перезапишет любые файлы сервера. Добавь `filter=\"data\"` (Python 3.12+) или проверяй каждый путь перед распаковкой.",
        en: "`tarfile.extractall` without `filter=` extracts paths like `../../etc/cron.d/x` and links that point outside: a crafted archive overwrites any file on the server. Pass `filter=\"data\"` (Python 3.12+) or check every path before extracting.",
    },
    Rule {
        id: "repoguard-sast-archive-traversal", langs: &[Go, Java],
        sink: r"(?:filepath\.Join\s*\([^)\n]*\b\w+\.Name\b|new\s+File\s*\([^,\n]+,\s*\w*(?:[eE]ntry|ze)\w*\.getName\s*\(\s*\)\s*\))",
        taint: false, dynamic: false, unless: r"filepath\.IsLocal|strings\.HasPrefix|filepath\.Rel|getCanonicalPath|normalize\(\)", severity: Severity::Low, cwe: "CWE-22",
        title: "Archive extracted without a path check", title_ru: "Архив распаковывается без проверки путей",
        ru: "Путь файла внутри архива склеивается с папкой назначения: имя вроде `../../app/config` выведет запись за её пределы (Zip Slip). Если проверки ниже нет, проверь, что итоговый путь начинается с папки назначения (`filepath.IsLocal`, `getCanonicalPath().startsWith`).",
        en: "An archive entry name is joined to the target folder: a name like `../../app/config` writes outside it (Zip Slip). Unless it is checked below, make sure the resulting path stays inside the target (`filepath.IsLocal`, `getCanonicalPath().startsWith`).",
    },
    Rule {
        id: "repoguard-sast-world-writable", langs: &[Py, Js, Php, Go, Ruby],
        sink: r"(?:\b(?:chmod|chmodSync|Chmod|WriteFile|MkdirAll|Mkdir|OpenFile|makedirs|mkdir|mkdirSync|writeFileSync)\s*\([^\n]*[,(]\s*(?:mode\s*[:=]\s*)?0o?[0-7]?[0-7][0-7][2367]\b|\bmode\s*:\s*0o?[0-7]?[0-7][0-7][2367]\b)",
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-732",
        title: "File writable by everyone", title_ru: "Файл доступен на запись всем",
        ru: "Права вроде `0777` или `0666` разрешают любому пользователю сервера менять файл или папку: так подменяют код, конфиги и загруженные файлы. Обычно хватает `0644` для файлов и `0755` для папок, для секретов — `0600`.",
        en: "Permissions like `0777` or `0666` let any user on the server modify the file or folder, which is how code, configs and uploads get replaced. `0644` for files and `0755` for folders is usually enough; `0600` for secrets.",
    },
    Rule {
        id: "repoguard-sast-ssh-host-key-disabled", langs: &[Py, Go, Java],
        sink: r#"(?:set_missing_host_key_policy\s*\(\s*(?:paramiko\.)?(?:AutoAddPolicy|WarningPolicy)\b|\bssh\.InsecureIgnoreHostKey\s*\(|"StrictHostKeyChecking"\s*,\s*"no")"#,
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-295",
        title: "SSH host key not checked", title_ru: "Ключ SSH-сервера не проверяется",
        ru: "Подключение по SSH принимает любой ключ сервера: в той же сети можно подставить свой сервер и получить пароль или выполнять команды вместо настоящего. Храни ключ сервера в known_hosts и проверяй его (`RejectPolicy`, `ssh.FixedHostKey`, `knownhosts.New`).",
        en: "The SSH connection accepts any host key: someone on the network can put their own server in the middle and capture the password or the commands. Keep the host key in known_hosts and verify it (`RejectPolicy`, `ssh.FixedHostKey`, `knownhosts.New`).",
    },
    Rule {
        id: "repoguard-sast-weak-tls", langs: SERVER,
        sink: r#"(?:\bssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\bSSL\.(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_METHOD\b|\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b|\bsecureProtocol\s*:\s*['"](?:SSLv2|SSLv3|TLSv1|TLSv1_1)_method['"]|\bminVersion\s*:\s*['"]TLSv1(?:\.1)?['"]|SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.1)"\s*\))"#,
        taint: false, dynamic: false, unless: "", severity: Severity::Low, cwe: "CWE-326",
        title: "Outdated TLS version allowed", title_ru: "Разрешена устаревшая версия TLS",
        ru: "Разрешены SSLv3, TLS 1.0 или 1.1: у них известные атаки, и современные браузеры их уже не поддерживают. Ставь минимум TLS 1.2 (`ssl.PROTOCOL_TLS_CLIENT`, `tls.VersionTLS12`, `minVersion: 'TLSv1.2'`).",
        en: "SSLv3, TLS 1.0 or 1.1 are allowed: they have known attacks and modern browsers dropped them. Require at least TLS 1.2 (`ssl.PROTOCOL_TLS_CLIENT`, `tls.VersionTLS12`, `minVersion: 'TLSv1.2'`).",
    },
    Rule {
        id: "repoguard-sast-jwt-no-verify", langs: &[Js, Py, Java],
        sink: r#"(?i)(?:algorithms\s*[:=]\s*\[[^\]]*['"]none['"]|verify_signature['"]?\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False|\.parseUnsecuredClaims\s*\(|ignoreExpiration\s*:\s*true)"#,
        taint: false, dynamic: false, unless: "", severity: Severity::High, cwe: "CWE-347",
        title: "JWT signature not verified", title_ru: "Подпись JWT не проверяется",
        ru: "JWT принимается без проверки подписи (или с алгоритмом `none`): любой может выписать себе токен администратора. Проверяй подпись с явным списком алгоритмов, например `algorithms: ['HS256']`.",
        en: "JWTs are accepted without signature verification (or with `none`): anyone can mint an admin token. Verify the signature with an explicit algorithm list such as `algorithms: ['HS256']`.",
    },
    Rule {
        id: "repoguard-sast-cors-any-origin", langs: SERVER,
        sink: r#"(?i)(?:origin\s*:\s*(?:true|['"]\*['"])[^}\n]*credentials\s*:\s*true|credentials\s*:\s*true[^}\n]*origin\s*:\s*(?:true|['"]\*['"])|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]?\s*\*|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allowedOrigins\s*\(\s*"\*"\s*\))"#,
        taint: false, dynamic: false, unless: "", severity: Severity::Low, cwe: "CWE-942",
        title: "CORS allows any origin", title_ru: "CORS разрешает любой сайт",
        ru: "API разрешает запросы с любого сайта. Если API работает с cookie или токеном пользователя, чужой сайт сможет действовать от его имени. Укажи список своих доменов.",
        en: "The API accepts requests from any website. If it relies on the user's cookies or token, another site can act on their behalf. List your own domains instead.",
    },
    Rule {
        id: "repoguard-sast-debug-enabled", langs: &[Py],
        sink: r"(?:\bapp\.run\s*\([^)]*debug\s*=\s*True|^DEBUG\s*=\s*True\s*$)",
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-489",
        title: "Debug mode enabled", title_ru: "Включён режим отладки",
        ru: "Режим отладки в рабочем запуске показывает код и переменные при ошибке, а отладчик Werkzeug позволяет выполнить код на сервере. Включай debug только через переменную окружения на своём компьютере.",
        en: "Debug mode in a real deployment shows code and variables on errors, and the Werkzeug debugger lets anyone run code on the server. Enable debug only via an environment variable on your machine.",
    },
    Rule {
        id: "repoguard-sast-mass-assignment", langs: &[Js],
        sink: r"(?:\bnew\s+[A-Z]\w*\s*\(\s*req\.body\s*\)|\.(?:create|insertOne|insertMany|build|update|findByIdAndUpdate|findOneAndUpdate)\s*\([^)]*\breq\.body\s*\)|Object\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)|\{\s*\.\.\.req\.body\s*\})",
        taint: false, dynamic: false, unless: "", severity: Severity::Medium, cwe: "CWE-915",
        title: "Mass assignment", title_ru: "Массовое присваивание полей",
        ru: "Тело запроса целиком записывается в модель: пользователь может прислать лишнее поле (`isAdmin: true`, `balance`). Копируй только разрешённые поля.",
        en: "The whole request body is written into a model, so a user can send extra fields (`isAdmin: true`, `balance`). Copy only the allowed fields.",
    },
    Rule {
        id: "repoguard-sast-regex-injection", langs: &[Js, Py, Java],
        sink: r"(?:\bnew\s+RegExp|\bre\.(?:compile|match|search|findall|sub)|Pattern\.compile)\s*\(\s*(?:[A-Za-z_$][\w.$\[\]]*\s*[,)]|['\x22`][^'\x22`]*['\x22`]\s*\+|`[^`]*\$\{|f['\x22])",
        taint: true, dynamic: false, unless: r"(?i)escapeRegExp|re\.escape|_\.escapeRegExp|Pattern\.quote|escape-string-regexp", severity: Severity::Low, cwe: "CWE-1333",
        title: "Regex from user input", title_ru: "Регулярное выражение из запроса",
        ru: "Регулярное выражение строится из данных пользователя: специальный шаблон может «повесить» сервер (ReDoS). Экранируй ввод (`escapeRegExp`, `re.escape`).",
        en: "A regular expression is built from user input: a crafted pattern can hang the server (ReDoS). Escape the input (`escapeRegExp`, `re.escape`).",
    },
];

/// Откуда приходят данные пользователя.
fn source_re(lang: Lang) -> &'static Regex {
    static JS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:req|request|ctx\.request|ctx)\.(?:query|body|params|headers|cookies|files|file|rawBody)\b|\breq\.(?:param|get|header)\s*\(|\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b|\b(?:location\.(?:search|hash|href)|document\.(?:URL|location|cookie|referrer)|window\.location\.(?:search|hash|href|pathname)|window\.name)\b|\bsearchParams\.get\s*\(|\bformData\.get\s*\(|\buseSearchParams\s*\(|\bparams\.\w+|\bquery\.\w+").expect("js sources"));
    static PY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|FILES|COOKIES|META|body|query_params|path_params|get_json|get_data)\b|\bself\.get_argument\s*\(|\bflask\.request\b").expect("py sources"));
    static PHP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER\[['\x22](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF)['\x22]\])|\$request->(?:input|get|query|post|all)\s*\(|\bfile_get_contents\s*\(\s*['\x22]php://input").expect("php sources"));
    static JAVA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.getParameter(?:Values|Map)?\s*\(|\.getHeader\s*\(|\.getQueryString\s*\(|\.getCookies\s*\(|\.getInputStream\s*\(|\.getReader\s*\(|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam)\b").expect("java sources"));
    static RUBY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bparams\[|\bparams\.(?:require|permit|fetch)\b|\brequest\.(?:params|body|headers|query_string)\b|\bcookies\[").expect("ruby sources"));
    static GO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.(?:FormValue|PostFormValue|Query\(\)\.Get|URL\.Query|Param|Query|PostForm|GetHeader|Header\.Get)\s*\(|\br\.Body\b|\bc\.(?:Param|Query|PostForm|BindJSON|ShouldBind\w*)\s*\(").expect("go sources"));
    match lang {
        Js | Template => &JS,
        Py => &PY,
        Php => &PHP,
        Java => &JAVA,
        Ruby => &RUBY,
        Go => &GO,
    }
}

/// Строка собирается из частей: склейка, шаблонная строка, f-строка, `%`, `.format`, PHP "…$var…".
fn is_dynamic(line: &str, lang: Lang) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\$\{|["'`]\s*\+|\+\s*["'`]|["'`]\s*\.\s*\$|\$\w+\s*\.\s*["']|\bf["']|%\s*\(|["']\s*%\s*[\w(]|\.format\s*\(|\.concat\s*\(|String\.format\s*\(|#\{|\bfmt\.Sprintf\s*\(|\+\s*\w"#).expect("dynamic")
    });
    if RE.is_match(line) {
        return true;
    }
    // PHP: переменная внутри строки в двойных кавычках
    lang == Php && line.split('"').skip(1).step_by(2).any(|s| s.contains('$'))
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') && !t.starts_with("#{") && !t.starts_with("#[") || t.starts_with("/*") || t.starts_with("* ") || t == "*" || t.starts_with("<!--") || t.starts_with("--")
}

fn ident_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$?[A-Za-z_][A-Za-z0-9_]*").expect("ident"));
    &RE
}

/// Присваивание: `const a = …`, `a = …`, `$a = …`, `String a = …`, `{ a, b } = …`, `a, b = …`, `a := …`.
fn assigned_names(line: &str) -> Option<(Vec<String>, &str)> {
    static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:export\s+)?(?:(?:const|let|var|val|final|my|local)\s+)?(?:[A-Za-z_][\w<>\[\].?]*\s+)?(\{[^}]*\}|\[[^\]]*\]|\$?[A-Za-z_][\w.]*(?:\s*,\s*\$?[A-Za-z_]\w*)*)\s*(?::\s*[\w<>\[\]|. ]+)?\s*(?::=|=)\s*([^=>].*)$").expect("assign")
    });
    let c = ASSIGN.captures(line)?;
    let lhs = c.get(1)?.as_str();
    let rhs = c.get(2)?.as_str();
    let names = ident_re().find_iter(lhs).map(|m| m.as_str().to_string())
        .filter(|n| !["const", "let", "var"].contains(&n.as_str()))
        .collect::<Vec<_>>();
    if names.is_empty() { None } else { Some((names, rhs)) }
}

/// Параметры обработчика, которые заполняет фреймворк из запроса:
/// Flask `@app.route('/u/<id>')` + `def show(id)`, Spring `@RequestParam String name`.
fn route_params(lines: &[&str], i: usize, lang: Lang) -> Vec<String> {
    static FLASK_DEF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)").expect("def"));
    static SPRING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam)\b(?:\([^)]*\))?\s+(?:final\s+)?[\w<>\[\],.? ]+?\s+(\w+)\s*[,)]").expect("spring")
    });
    let line = lines[i];
    match lang {
        Py => {
            let Some(c) = FLASK_DEF.captures(line) else { return Vec::new() };
            // Декоратор маршрута с параметрами в угловых скобках — в нескольких строках выше
            let routed = lines[i.saturating_sub(4)..i].iter().any(|l| l.contains(".route(") && l.contains('<')
                || l.contains("@router.") || l.contains("@app.get(") || l.contains("@app.post("));
            if !routed { return Vec::new(); }
            c[1].split(',').filter_map(|p| p.split([':', '=']).next()).map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty() && p != "self" && p != "request" && !p.starts_with('*')).collect()
        }
        Java => SPRING.captures_iter(line).map(|c| c[1].to_string()).collect(),
        _ => Vec::new(),
    }
}

/// Начало новой функции или код верхнего уровня: переменные из прошлой функции сюда не доходят.
fn starts_scope(line: &str, lang: Lang) -> bool {
    static FUNC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:(?:public|private|protected|static|final|async|export|default|synchronized|abstract)\s+)*(?:def|func|function|fn|sub)\b|^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\],.? ]+\s+\w+\s*\(").expect("scope")
    });
    if FUNC.is_match(line) {
        return true;
    }
    // Обработчик маршрута, экспорт или класс на верхнем уровне начинают новую область
    matches!(lang, Js | Py | Ruby)
        && ["app.", "router.", "module.exports", "exports.", "export ", "class ", "@"].iter().any(|p| line.starts_with(p))
}

/// Имена параметров метода: `void f(String a, final int b)` → [a, b].
fn java_params(line: &str) -> Vec<String> {
    let Some(open) = line.find('(') else { return Vec::new() };
    let close = line[open..].find(')').map(|c| open + c).unwrap_or(line.len());
    line[open + 1..close].split(',')
        .filter_map(|p| ident_re().find_iter(p).last().map(|m| m.as_str().to_string()))
        .collect()
}

/// Строка без содержимого литералов, но с подстановками (`${x}`, `#{x}`, f"{x}", PHP "$x"):
/// `res.redirect('/app/products')` не упоминает переменную `products`.
fn strip_literals(line: &str) -> String {
    let b: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if !matches!(q, '"' | '\'' | '`') {
            out.push(q);
            i += 1;
            continue;
        }
        let fstring = i > 0 && matches!(b[i - 1], 'f' | 'F');
        out.push(q);
        i += 1;
        while i < b.len() && b[i] != q {
            if b[i] == '\\' {
                i += 2;
                continue;
            }
            let interp = matches!(b[i], '$' | '#') && b.get(i + 1) == Some(&'{');
            if interp || (fstring && b[i] == '{') {
                let start = if interp { i + 2 } else { i + 1 };
                let mut depth = 1;
                let mut j = start;
                while j < b.len() && depth > 0 {
                    match b[j] {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let end = if depth == 0 { j - 1 } else { j };
                out.push(' ');
                out.extend(b[start..end].iter());
                out.push(' ');
                i = j;
                continue;
            }
            // PHP: "… $id …"
            if q == '"' && b[i] == '$' && b.get(i + 1).is_some_and(|c| c.is_alphabetic() || *c == '_') {
                out.push(' ');
                while i < b.len() && (b[i] == '$' || b[i].is_alphanumeric() || b[i] == '_') {
                    out.push(b[i]);
                    i += 1;
                }
                out.push(' ');
                continue;
            }
            i += 1;
        }
        if i < b.len() {
            out.push(q);
        }
        i += 1;
    }
    out
}

fn mentions(line: &str, tainted: &HashSet<String>) -> bool {
    if tainted.is_empty() {
        return false;
    }
    let line = strip_literals(line);
    ident_re().find_iter(&line).any(|m| {
        let w = m.as_str();
        // `user.name` → проверяем и `user`
        tainted.contains(w) || w.split('.').next().is_some_and(|h| tainted.contains(h))
    })
}

fn compiled() -> &'static Vec<(Regex, Option<Regex>)> {
    static C: LazyLock<Vec<(Regex, Option<Regex>)>> = LazyLock::new(|| {
        RULES.iter().map(|r| (
            Regex::new(r.sink).unwrap_or_else(|e| panic!("{}: {e}", r.id)),
            if r.unless.is_empty() { None } else { Some(Regex::new(r.unless).unwrap_or_else(|e| panic!("{} unless: {e}", r.id))) },
        )).collect()
    });
    &C
}

fn sink_set() -> &'static RegexSet {
    static SET: LazyLock<RegexSet> = LazyLock::new(|| RegexSet::new(RULES.iter().map(|r| r.sink)).expect("sink set"));
    &SET
}

/// Разработчик проверил место и пометил его: `repoguard:allow`, а также пометки Semgrep, Bandit и Sonar.
fn is_suppressed(line: &str) -> bool {
    ["repoguard:allow", "nosemgrep", "nosec", "NOSONAR"].iter().any(|m| line.contains(m))
}

/// Показ строки кода в отчёте: обрезаем, длинные строковые литералы маскируем (там может быть ключ).
fn snippet(line: &str) -> String {
    static LIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(["'`])([^"'`\s]{20,})(["'`])"#).expect("lit"));
    let t = line.trim();
    let t = LIT.replace_all(t, |c: &regex::Captures| format!("{}{}{}", &c[1], crate::util::mask(&c[2]), &c[3])).to_string();
    if t.chars().count() > 160 { format!("{}…", t.chars().take(160).collect::<String>()) } else { t }
}

/// Найти уязвимости в одном файле.
pub fn scan_file(path: &str, content: &str) -> Vec<Finding> {
    let Some(lang) = lang_of(path) else { return Vec::new() };
    // Тесты, примеры и документация: уязвимый код там — норма (учебные примеры, проверки атак)
    if is_vendored(path) || crate::detect::is_docs_path(path) || crate::detect::is_test_path(path)
        || crate::detect::is_example_path(path) || content.len() > 2_000_000 {
        return Vec::new();
    }
    let lines: Vec<&str> = content.lines().collect();
    let source = source_re(lang);
    let rules = compiled();
    let mut tainted: HashSet<String> = HashSet::new();
    let mut out: Vec<Finding> = Vec::new();
    // Номер строки, где началась текущая функция: склеиваем находки только внутри неё
    let mut scope_line = 0usize;
    let checks_redirects = ["url_has_allowed_host", "is_safe_url", "isSafeUrl", "isRelativeUrl", "safe_redirect"]
        .iter().any(|s| content.contains(s));
    for (i, raw) in lines.iter().enumerate() {
        // Минифицированный код и данные не разбираем
        if raw.len() > 600 || is_comment(raw) {
            continue;
        }
        let line = *raw;
        if starts_scope(line, lang) {
            // Java: обработчик часто передаёт параметр запроса во вспомогательный метод того же класса
            // с тем же именем параметра (`completed(@RequestParam String query)` → `injectableQuery(String query)`)
            let keep: HashSet<String> = if lang == Java { java_params(line).into_iter().filter(|p| tainted.contains(p)).collect() } else { HashSet::new() };
            tainted = keep;
            scope_line = i + 1;
        }
        for p in route_params(&lines, i, lang) {
            tainted.insert(p);
        }
        let from_user = source.is_match(line) || mentions(line, &tainted);
        // Python: `with open(path_from_request) as f:` — f тоже «грязный»
        if lang == Py {
            static WITH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?with\s+(.+?)\s+as\s+(\w+)\s*:").expect("with"));
            if let Some(c) = WITH.captures(line) {
                if source.is_match(&c[1]) || mentions(&c[1], &tainted) {
                    tainted.insert(c[2].to_string());
                }
            }
        }
        // Значение из запроса сохраняется в переменную — переменная тоже «грязная»
        if let Some((names, rhs)) = assigned_names(line) {
            if source.is_match(rhs) || mentions(rhs, &tainted) {
                tainted.extend(names);
            }
        }
        // Быстрая проверка всех правил разом: большинство строк не содержит ни одного опасного вызова
        let hits = sink_set().matches(line);
        if !hits.matched_any() || is_suppressed(line) {
            continue;
        }
        for (idx, (rule, (_, unless))) in RULES.iter().zip(rules).enumerate() {
            if !rule.langs.contains(&lang) || !hits.matched(idx) {
                continue;
            }
            // Файл сам проверяет адрес перенаправления (Django url_has_allowed_host_and_scheme и т.п.)
            if rule.id == "repoguard-sast-open-redirect" && checks_redirects {
                continue;
            }
            if unless.as_ref().is_some_and(|u| u.is_match(line)) {
                continue;
            }
            if rule.taint && !from_user {
                continue;
            }
            if rule.dynamic && !is_dynamic(line, lang) {
                continue;
            }
            let n = i + 1;
            // Один пункт на правило в пределах нескольких строк (сборка запроса + вызов)
            if out.iter().any(|f| f.rule_id == rule.id && n - f.line <= 6 && f.line >= scope_line) {
                continue;
            }
            out.push(make(rule, path, n, line));
        }
    }
    out
}

fn make(rule: &Rule, path: &str, line: usize, text: &str) -> Finding {
    let shown = snippet(text);
    Finding {
        kind: KIND.into(),
        context: String::new(),
        reachable_from: Vec::new(),
        previous_paths: Vec::new(),
        other_locations: Vec::new(),
        git_status: GitStatus::None,
        rule_id: rule.id.into(),
        title: rule.title.into(),
        description: format!("{} ({})", rule.en, rule.cwe),
        advice: rule.ru.into(),
        advice_en: rule.en.into(),
        severity: rule.severity,
        file: path.into(),
        line,
        column: 1,
        fingerprint: fingerprint(rule.id, path, &text.split_whitespace().collect::<Vec<_>>().join(" ")),
        masked_secret: shown,
        entropy: 0.0,
        location: Location::Current,
        commit: None,
        web_link: None,
        from_binary: false,
        in_docs: false,
    }
}

/// Русское название правила.
pub fn title_ru(rule_id: &str) -> Option<&'static str> {
    RULES.iter().find(|r| r.id == rule_id).map(|r| r.title_ru)
}

/// CWE правила (для SARIF и отчёта).
pub fn cwe(rule_id: &str) -> Option<&'static str> {
    RULES.iter().find(|r| r.id == rule_id).map(|r| r.cwe)
}

/// Короткое действие для блока «Что сделать сначала».
pub fn action_text(f: &Finding) -> (String, String) {
    let at = format!("{}:{}", f.file, f.line);
    let ru = title_ru(&f.rule_id).unwrap_or("Уязвимость в коде");
    (format!("Исправить: {ru} ({at})"), format!("Fix: {} ({at})", f.title))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_compile() {
        assert_eq!(compiled().len(), RULES.len());
        for l in [Js, Py, Php, Java, Ruby, Go, Template] {
            let _ = source_re(l);
        }
    }

    #[test]
    fn assignments_are_parsed() {
        assert_eq!(assigned_names("const id = req.query.id;").unwrap().0, ["id"]);
        assert_eq!(assigned_names("  const { name, age } = req.body").unwrap().0, ["name", "age"]);
        assert_eq!(assigned_names("$id = $_GET['id'];").unwrap().0, ["$id"]);
        assert_eq!(assigned_names("String user = request.getParameter(\"u\");").unwrap().0, ["user"]);
        assert_eq!(assigned_names("q, n = request.args['q'], 1").unwrap().0, ["q", "n"]);
        assert!(assigned_names("if (a == b) {").is_none());
    }
}
