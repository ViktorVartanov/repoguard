import type { Lang } from "./api";

export function formatDate(unixSeconds: number, lang: Lang, withTime = true): string {
  const d = new Date(unixSeconds * 1000);
  return d.toLocaleString(lang === "ru" ? "ru-RU" : "en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    ...(withTime ? { hour: "2-digit", minute: "2-digit" } : {}),
  });
}

export function formatDuration(ms: number, lang: Lang): string {
  const ru = lang === "ru";
  if (ms < 1000) return `${ms} ${ru ? "мс" : "ms"}`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0)} ${ru ? "с" : "s"}`;
  const m = Math.floor(s / 60);
  const rest = Math.round(s % 60);
  return ru ? `${m} мин ${rest} с` : `${m} min ${rest} s`;
}

export function formatElapsed(ms: number): string {
  const total = Math.floor(ms / 1000);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

/** Для URL-подобного пути показываем короче: …/very/long/path/file.ts */
export function shortPath(path: string, max = 60): string {
  if (path.length <= max) return path;
  // Windows-пути (C:\a\b) делим по «\», остальные по «/», и сохраняем родной разделитель.
  const sep = path.includes("\\") && !path.includes("/") ? "\\" : "/";
  const parts = path.split(/[\\/]/).filter(Boolean);
  const file = parts.pop() ?? "";
  let out = file;
  for (let i = parts.length - 1; i >= 0; i--) {
    const candidate = `${parts[i]}${sep}${out}`;
    if (candidate.length + 2 > max) break;
    out = candidate;
  }
  return `…${sep}${out}`;
}

/** Команда обновления пакета для своей экосистемы. */
export function upgradeCommand(ecosystem: string, name: string, version: string): string | null {
  switch (ecosystem) {
    case "npm":
      return `npm install ${name}@${version}`;
    case "PyPI":
      return `pip install "${name}>=${version}"`;
    case "Go":
      return `go get ${name}@v${version}`;
    case "crates.io":
      return `cargo update -p ${name} --precise ${version}`;
    case "NuGet":
      return `dotnet add package ${name} --version ${version}`;
    case "Packagist":
      return `composer require ${name}:^${version}`;
    case "RubyGems":
      return `bundle update ${name}`;
    default:
      return null;
  }
}

export function osPathSeparator(): string {
  return navigator.userAgent.includes("Windows") ? "\\" : "/";
}

const CONFIG_TITLES_RU: Record<string, string> = {
  "repoguard-public-env-secret": "Секретный ключ виден в браузере",
  "repoguard-firebase-open-rules": "Правила Firebase открыты всем",
  "repoguard-firebase-test-mode": "Firebase в тестовом режиме",
  "repoguard-supabase-no-rls": "Таблица Supabase без RLS",
  "repoguard-supabase-rls-disabled": "RLS выключен",
  "repoguard-supabase-open-policy": "Политика разрешает всем менять данные",
  "repoguard-sealed-secret": "Sealed secret (зашифровано)",
  "repoguard-keepass-database": "База паролей KeePass",
  "repoguard-docker-root": "Контейнер работает от root",
  "repoguard-docker-latest": "Образ без версии",
  "repoguard-docker-secret-env": "Секрет зашит в образ",
  "repoguard-docker-curl-pipe": "Скрипт из интернета сразу в оболочку",
  "repoguard-container-privileged": "Контейнер с полными правами",
  "repoguard-container-root": "Контейнеру разрешён root",
  "repoguard-compose-db-exposed": "Порт базы данных открыт в сеть",
  "repoguard-tf-open-ingress": "Порт управления или базы открыт в интернет",
  "repoguard-tf-public-storage": "Хранилище или база доступны всем",
  "repoguard-tf-unencrypted": "Шифрование хранилища выключено",
  "repoguard-gha-pr-target-checkout": "pull_request_target запускает код из чужого PR",
  "repoguard-gha-script-injection": "Текст из PR или issue подставляется в команду",
  "repoguard-gha-unpinned-action": "Action без закреплённой версии",
  "repoguard-gha-write-all": "У токена workflow полный доступ на запись",
  "repoguard-sast-sql-injection": "SQL-инъекция",
  "repoguard-sast-nosql-injection": "NoSQL-инъекция",
  "repoguard-sast-command-injection": "Внедрение команд ОС",
  "repoguard-sast-code-injection": "Выполнение кода из запроса (eval)",
  "repoguard-sast-ssti": "Внедрение в шаблон (SSTI)",
  "repoguard-sast-xss": "XSS: HTML из данных пользователя",
  "repoguard-sast-unescaped-template": "Экранирование выключено",
  "repoguard-sast-path-traversal": "Обход каталогов (path traversal)",
  "repoguard-sast-file-inclusion": "Подключение файла из запроса (LFI/RFI)",
  "repoguard-sast-ssrf": "Запрос сервера по адресу из запроса (SSRF)",
  "repoguard-sast-open-redirect": "Открытое перенаправление",
  "repoguard-sast-deserialization": "Небезопасная десериализация",
  "repoguard-sast-xxe": "XXE: включены внешние сущности XML",
  "repoguard-sast-unsafe-reflection": "Класс или метод выбирается из запроса",
  "repoguard-sast-unsafe-yaml": "Небезопасная загрузка YAML",
  "repoguard-sast-tls-verify-disabled": "Проверка сертификата TLS выключена",
  "repoguard-sast-weak-hash": "Слабый хэш (MD5/SHA-1)",
  "repoguard-sast-insecure-random": "Предсказуемое случайное число для секрета",
  "repoguard-sast-weak-cipher": "Слабое шифрование",
  "repoguard-sast-jwt-no-verify": "Подпись JWT не проверяется",
  "repoguard-sast-cors-any-origin": "CORS разрешает любой сайт",
  "repoguard-sast-debug-enabled": "Включён режим отладки",
  "repoguard-sast-mass-assignment": "Массовое присваивание полей",
  "repoguard-sast-prototype-pollution": "Загрязнение прототипа",
  "repoguard-sast-regex-injection": "Регулярное выражение из запроса",
  "repoguard-sast-archive-traversal": "Архив распаковывается без проверки путей",
  "repoguard-sast-world-writable": "Файл доступен на запись всем",
  "repoguard-sast-ssh-host-key-disabled": "Ключ SSH-сервера не проверяется",
  "repoguard-sast-weak-tls": "Разрешена устаревшая версия TLS",
};

/** «файл:строка», а для находки на весь файл — «файл · весь файл» (без «:0»). */
export function placeOf(f: { file: string; line: number; fromBinary?: boolean }, wholeFile: string): string {
  if (f.fromBinary) return f.file;
  return f.line > 0 ? `${f.file}:${f.line}` : `${f.file} · ${wholeFile}`;
}

/** Название находки на языке интерфейса (у ошибок настройки есть русское). */
export function findingTitle(f: { ruleId: string; title: string }, lang: string): string {
  return (lang === "ru" && CONFIG_TITLES_RU[f.ruleId]) || f.title;
}
