"use strict";

const $ = selector => document.querySelector(selector);
const esc = value => String(value ?? "").replace(/[&<>'"]/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[char]));
const sizeLabel = value => {
  const units = ["B", "kB", "MB", "GB", "TB"];
  let amount = Number(value), index = 0;
  while (amount >= 1024 && index < units.length - 1) { amount /= 1024; index++; }
  return `${amount.toLocaleString("de-DE", {maximumFractionDigits: index ? 1 : 0})} ${units[index]}`;
};
const modifiedLabel = value => new Intl.DateTimeFormat("de-DE", {dateStyle:"medium",timeZone:"UTC"}).format(new Date(value * 1000));
function icon(name) {
  const paths = {
    download: '<path d="M12 3v12m-5-5 5 5 5-5"/><path d="M5 16v4h14v-4"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>',
    eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    close: '<path d="m6 6 12 12M6 18 18 6"/>',
    file: '<path d="M14 2H5v20h14V7zM14 2v5h5M8 12h8M8 16h8"/>',
  };
  return `<svg class="action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths[name]}</svg>`;
}
let session = null, timer, debounce, request, activeDocument = null, initialFilters = null;
let nextCursor = "", firstPageSignature = null, loadedContinuation = false;
let detailRequest = null, mailRequest = null;
let officeExtensions = new Set(), officeRequest = null, officeOrigin = "";
const mailExtensions = new Set(["eml", "emlx", "msg"]);
const fileTypeIcons = new Map();
for (const [name, extensions] of [
  ["python", ["py", "pyw", "pyi", "pyx"]],
  ["javascript", ["js", "jsx", "mjs", "cjs"]],
  ["typescript", ["ts", "tsx", "mts", "cts"]],
  ["console", ["sh", "bash", "zsh", "fish", "bat", "cmd"]],
  ["powershell", ["ps1", "psd1", "psm1"]],
  ["go", ["go"]], ["rust", ["rs"]], ["java", ["java", "class", "jar"]],
  ["c", ["c", "h"]], ["cpp", ["cc", "cpp", "cxx", "hpp", "hxx"]], ["csharp", ["cs", "csproj"]],
  ["ruby", ["rb", "erb"]], ["php", ["php", "phtml"]],
  ["html", ["html", "htm", "xhtml"]], ["css", ["css", "scss", "sass", "less"]],
  ["json", ["json", "jsonc", "jsonl"]], ["xml", ["xml", "xsd", "xsl", "xslt"]], ["yaml", ["yaml", "yml"]],
  ["markdown", ["md", "markdown", "mdx"]], ["pdf", ["pdf"]],
  ["word", ["doc", "docx", "docm", "dot", "dotx", "odt", "rtf"]],
  ["table", ["xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "ods", "csv", "tsv"]],
  ["powerpoint", ["ppt", "pptx", "pptm", "pps", "ppsx", "odp"]],
  ["email", mailExtensions],
  ["image", ["avif", "bmp", "gif", "heic", "ico", "jpeg", "jpg", "png", "psd", "svg", "tif", "tiff", "webp"]],
  ["audio", ["aac", "flac", "m4a", "mp3", "ogg", "opus", "wav"]],
  ["video", ["avi", "m4v", "mkv", "mov", "mp4", "mpeg", "webm", "wmv"]],
  ["zip", ["7z", "bz2", "gz", "rar", "tar", "tgz", "xz", "zip"]],
  ["database", ["db", "mdb", "sql", "sqlite", "sqlite3"]],
  ["3d", ["3ds", "dwf", "dwg", "dxf", "ifc", "obj", "skp", "stl", "stp", "step"]],
]) {
  for (const extension of extensions) fileTypeIcons.set(extension, name);
}
const fileNameIcons = new Map([
  ["makefile", "makefile"], ["gnumakefile", "makefile"],
  ["readme", "readme"], ["readme.md", "readme"], ["readme.txt", "readme"], ["readme.rst", "readme"],
]);
// Require a letter, while allowing extensions such as 7z, library-ms and c++.
const plausibleFileExtension = /^(?=.*\p{L})[\p{L}\p{N}][\p{L}\p{N}\p{M}_+-]*$/u;
const pageSize = 40;
const visibleDocuments = new Map();
const searchEnd = $("#search-end");
const searchObserver = new IntersectionObserver(entries => {
  if (entries.some(entry => entry.isIntersecting)) loadDocuments({append:true});
}, {rootMargin:"0px 0px 480px"});

function clearResults() {
  clearTimeout(debounce);
  request?.abort();
  request = null;
  nextCursor = "";
  firstPageSignature = null;
  loadedContinuation = false;
  searchObserver.unobserve(searchEnd);
  visibleDocuments.clear();
  $("#documents").replaceChildren();
  $("#search-empty").hidden = true;
  $("#search-loading").hidden = true;
  $("#search-error").hidden = true;
  $("#retry-search").hidden = true;
}

function startSearch(delay = 0) {
  clearResults();
  window.scrollTo(0, 0);
  $("#search-loading").hidden = false;
  if (delay) debounce = setTimeout(loadDocuments, delay);
  else loadDocuments();
}

async function api(path, options = {}) {
  const response = await fetch(path, {...options,credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":path === "/api/login" ? "login" : session?.csrfToken || "",...(options.headers || {})}});
  let body = {};
  try { body = await response.json(); } catch (_) { /* Empty response. */ }
  if (response.status === 401 && !options.optional) { showLogin(); throw new Error("Bitte erneut anmelden."); }
  if (!response.ok) throw Object.assign(new Error(body.error || "Anfrage fehlgeschlagen"), {status:response.status});
  return body;
}
function notice(message) {
  $("#toast").textContent = message; $("#toast").hidden = false;
  setTimeout(() => { $("#toast").hidden = true; }, 4000);
}
function showLogin() {
  session = null; clearInterval(timer); clearResults();
  dismissDocument();
  $("#portal-view").hidden = true; $("#login-view").hidden = false;
  $("#login-form input[name=username]").focus();
}
function showFiles(value) {
  session = value;
  $("#session-user").textContent = value.user;
  $("#admin-link").hidden = value.role !== "domain-admin";
  $("#login-view").hidden = true; $("#portal-view").hidden = false;
  const params = new URLSearchParams(location.search);
  initialFilters = {source:params.get("source") || "",type:params.get("type") || ""};
  $("#search-query").value = params.get("q") || "";
  $("#search-scope").value = params.get("scope") || "all";
  $("#sort-filter").value = params.get("sort") || "recent";
  $("#source-filter").value = "";
  $("#type-filter").value = "";
  startSearch(); syncDocumentRoute(); clearInterval(timer);
  api("/api/office", {optional:true}).then(data => {
    if (session !== value) return;
    officeExtensions = new Set(data.extensions);
    for (const button of $("#documents").querySelectorAll("[data-document]")) {
      const row = visibleDocuments.get(button.dataset.document);
      if (row && officeExtensions.has(row.extension) && !row.hasPreview) {
        button.querySelector(".document-thumbnail").innerHTML = cardPreview(row);
      }
    }
    if (activeDocument) loadDetail(activeDocument, false);
  }).catch(() => { /* Euro-Office may be disabled or temporarily unavailable. */ });
  timer = setInterval(() => {
    if (document.hidden || !session) return;
    // Keep the loaded list and its cursor stable once the user scrolls past the first batch.
    if (!loadedContinuation && firstPageSignature !== null && $("#search-error").hidden) {
      loadDocuments({background:true});
    }
    if (activeDocument && $("#document-preview").dataset.url !== "office:edit") loadDetail(activeDocument, false);
  }, 2000);
}
function filters() {
  return new URLSearchParams({q:$("#search-query").value,scope:$("#search-scope").value || "all",source:$("#source-filter").value,type:$("#type-filter").value,sort:$("#sort-filter").value || "recent"});
}
function updateOptions(select, items, firstLabel) {
  const current = select.value || (initialFilters && initialFilters[select.id === "source-filter" ? "source" : "type"]) || "";
  const html = `<option value="">${firstLabel}</option>` + items.map(item => `<option value="${esc(item.id)}">${esc(item.label)}</option>`).join("");
  if (select.innerHTML !== html) select.innerHTML = html;
  if (select.value !== current) {
    select.value = current;
    if (!select.value) select.value = "";
  }
}

async function loadDocuments({append = false, background = false} = {}) {
  if (!session || request || (append && !nextCursor)) return;
  const cursor = append ? nextCursor : "";
  const controller = new AbortController(); request = controller;
  searchObserver.unobserve(searchEnd);
  if (!background) {
    $("#search-error").hidden = true;
    $("#retry-search").hidden = true;
    $("#search-loading").hidden = false;
  }
  try {
    const params = filters();
    const query = new URLSearchParams(params);
    query.set("limit", pageSize);
    if (cursor) query.set("cursor", cursor);
    const result = await api("/api/documents?" + query, {signal:controller.signal});
    if (request !== controller || !session) return;
    if (!append) {
      updateOptions($("#source-filter"), result.sources.map(source => ({id:source.id,label:source.kind === "private" ? "Mein Private-Ordner" : source.label})), "Alle Ordner");
      // Keep short, explicitly selected types available in older search links.
      const selectedType = params.get("type") || initialFilters?.type || null;
      const availableTypes = result.types.filter(type =>
        [...type].length <= 8 && (type === selectedType || plausibleFileExtension.test(type)));
      updateOptions($("#type-filter"), availableTypes.map(type => ({id:type,label:type.toUpperCase()})), "Alle Dateitypen");
      initialFilters = null;
      if ($("#source-filter").value !== params.get("source") || $("#type-filter").value !== params.get("type")) {
        startSearch();
        return;
      }
      const filtered = params.get("q") || params.get("source") || params.get("type") || params.get("scope") !== "all" || params.get("sort") !== "recent";
      history.replaceState(history.state, "", "/" + (filtered ? "?" + params : "") + location.hash);
      const signature = JSON.stringify(result.items);
      if (signature !== firstPageSignature) {
        firstPageSignature = signature;
        visibleDocuments.clear();
        $("#documents").replaceChildren();
      }
    }
    nextCursor = result.hasMore && result.nextCursor !== cursor ? result.nextCursor || "" : "";
    loadedContinuation ||= append;
    const cards = [];
    for (const row of result.items) {
      if (visibleDocuments.has(row.id)) continue;
      visibleDocuments.set(row.id, row);
      cards.push(documentCard(row));
    }
    if (cards.length) $("#documents").insertAdjacentHTML("beforeend", cards.join(""));
    $("#search-empty").hidden = visibleDocuments.size > 0 || Boolean(nextCursor);
  } catch (error) {
    if (!background && request === controller && error.name !== "AbortError") {
      $("#search-error").textContent = error.message;
      $("#search-error").hidden = false;
      $("#retry-search").hidden = false;
    }
  } finally {
    if (request === controller) {
      request = null;
      $("#search-loading").hidden = true;
      if (nextCursor && $("#search-error").hidden) searchObserver.observe(searchEnd);
    }
  }
}

function documentCard(row) {
  return `<article class="document-card">
    <button type="button" class="document-open" data-document="${esc(row.id)}" aria-label="Öffnen: ${esc(row.name)}">
      <span class="document-list-icon">${documentTypeIcon(row)}</span>
      <div class="document-thumbnail">${cardPreview(row)}</div>
      <div class="document-description"><h2 title="${esc(row.name)}">${esc(row.name)}</h2><p class="document-path" title="${esc(row.path)}">${esc(row.path)}</p></div>
    </button><footer><span title="${esc(row.source)}">${esc(row.kind === "private" ? "Private" : row.source)} · ${sizeLabel(row.size)}<small>${modifiedLabel(row.modified)} UTC</small></span><a class="button icon-button" href="/api/documents/${row.id}/download" download="${esc(row.name)}" aria-label="Herunterladen: ${esc(row.name)}" title="Herunterladen">${icon("download")}</a></footer>
  </article>`;
}

function documentTypeIcon(row) {
  const name = fileNameIcons.get(row.name.toLowerCase()) || fileTypeIcons.get(row.extension) || "document";
  return `<svg class="document-type-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="#file-icon-${name}"/></svg>`;
}

function cardPreview(row) {
  const placeholder = `<div class="document-placeholder">${documentTypeIcon(row)}<span>${esc((row.extension || "Datei").toUpperCase())}</span></div>`;
  if (row.hasPreview) return `<img src="/api/documents/${row.id}/preview?v=${row.version}" loading="lazy" alt="">`;
  if (row.extension === "msg") {
    return placeholder + `<img src="/api/documents/${row.id}/mail-thumbnail?v=${row.version}" loading="lazy" decoding="async" class="mail-thumbnail" alt="">`;
  }
  if (officeExtensions.has(row.extension) && row.size <= 25 * 1024 * 1024) {
    return placeholder + `<img src="/api/office/thumbnail/${row.id}?v=${row.version}" loading="lazy" class="office-thumbnail" alt="">`;
  }
  return placeholder;
}
const documentHash = id => `#/documents/${id}`;

function dismissDocument() {
  detailRequest?.abort();
  detailRequest = null;
  mailRequest?.abort();
  mailRequest = null;
  officeRequest?.abort();
  officeRequest = null;
  officeOrigin = "";
  activeDocument = null;
  $("#document-edit").hidden = true;
  $("#document-edit").disabled = false;
  $("#document-preview").replaceChildren();
  delete $("#document-preview").dataset.url;
  if ($("#document-dialog").open) $("#document-dialog").close();
}

function syncDocumentRoute() {
  const id = session && /^#\/documents\/([a-f0-9]{32})$/.exec(location.hash)?.[1];
  if (id === activeDocument) return;
  dismissDocument();
  if (id) {
    activeDocument = id;
    loadDetail(id);
  }
}

function closeDocument() {
  dismissDocument();
  if (history.state?.documentDialog) history.back();
  else history.replaceState(history.state, "", location.pathname + location.search);
}

function showMailPreview(preview, row) {
  const key = `mail:${row.version}`;
  if (preview.dataset.url === key) return;
  preview.dataset.url = key;
  const message = document.createElement("article");
  message.className = "mail-message";
  const [header, text = ""] = (row.text || "").split(/\n\n(.*)/s, 2);
  const fields = Object.fromEntries(header.split("\n").map(line => {
    const separator = line.indexOf(": ");
    return separator < 0 ? ["", ""] : [line.slice(0, separator), line.slice(separator + 2)];
  }));
  renderMail(message, row, {subject:fields.Betreff, from:fields.Von, to:fields.An, cc:fields.Cc, date:fields.Datum, text});
  preview.replaceChildren(message);
  loadMailView(message, row);
}

async function loadMailView(message, row) {
  mailRequest?.abort();
  const request = new AbortController();
  mailRequest = request;
  const status = document.createElement("div");
  status.className = "mail-status";
  status.setAttribute("role", "status");
  status.textContent = "Nachricht wird geladen …";
  message.querySelector(".mail-status")?.remove();
  message.append(status);
  try {
    const mail = await api(`/api/documents/${row.id}/mail?v=${encodeURIComponent(row.version)}`, {signal:request.signal});
    if (request.signal.aborted || !message.isConnected) return;
    renderMail(message, row, mail);
  } catch (error) {
    if (request.signal.aborted || !message.isConnected) return;
    status.textContent = "Die vollständige Nachricht konnte nicht geladen werden.";
    const retry = document.createElement("button");
    retry.type = "button";
    retry.textContent = "Erneut laden";
    retry.addEventListener("click", () => loadMailView(message, row));
    status.append(retry);
  } finally {
    if (mailRequest === request) mailRequest = null;
  }
}

function renderMail(message, row, mail) {
  const envelope = document.createElement("header");
  envelope.className = "mail-envelope";
  const subject = document.createElement("h3");
  subject.textContent = mail.subject || row.name.replace(/\.(msg|emlx?)$/i, "");
  envelope.append(subject);
  const meta = document.createElement("dl");
  meta.className = "mail-meta";
  for (const [label, value] of [["Von",mail.from],["An",mail.to],["Cc",mail.cc],["Datum",mail.date]]) {
    if (!value) continue;
    const term = document.createElement("dt"), description = document.createElement("dd");
    term.textContent = label;
    description.textContent = value;
    meta.append(term, description);
  }
  if (meta.childElementCount) envelope.append(meta);

  const body = document.createElement("div");
  body.className = "mail-body";
  if (mail.blockedImages || mail.unavailableImages) {
    const notice = document.createElement("p");
    notice.className = "mail-image-notice";
    notice.textContent = mail.blockedImages
      ? "Externe Bilder wurden blockiert."
      : "Ein eingebettetes Bild konnte nicht angezeigt werden.";
    body.append(notice);
  }
  if (mail.text) {
    const text = document.createElement("div");
    text.className = "mail-plain-text";
    text.textContent = mail.text;
    body.append(text);
  }
  if (mail.body?.length) body.append(renderMailContent(mail.body, mail.images || []));
  if (!mail.text && !mail.body?.length && mail.attachments) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "Kein lesbarer Nachrichtentext verfügbar.";
    body.append(empty);
  }
  message.replaceChildren(envelope);
  if (mail.attachments?.length) message.append(renderMailAttachments(row, mail.attachments));
  message.append(body);
}

const mailTags = new Set(["p", "div", "span", "br", "hr", "strong", "b", "em", "i", "u", "s", "pre", "code", "blockquote",
  "ul", "ol", "li", "table", "thead", "tbody", "tfoot", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "a"]);

function renderMailContent(nodes, images) {
  const fragment = document.createDocumentFragment();
  let breaks = 0;
  for (const node of nodes) {
    if (node.tag === "text") {
      fragment.append(document.createTextNode(node.text || ""));
      if (node.text?.trim()) breaks = 0;
    } else if (node.tag === "plain") {
      const text = document.createElement("span");
      text.className = "mail-plain-text";
      text.textContent = node.text || "";
      fragment.append(text);
      breaks = 0;
    } else if (node.tag === "img") {
      const src = images[node.image - 1];
      if (!src || !/^data:image\/(png|jpeg|gif|webp);base64,/.test(src)) continue;
      const image = document.createElement("img");
      image.className = "mail-inline-image";
      image.alt = node.text || "Eingebettetes Bild";
      image.src = src;
      image.decoding = "async";
      if (node.width) image.width = node.width;
      fragment.append(image);
      breaks = 0;
    } else if (mailTags.has(node.tag)) {
      if (node.tag === "br") {
        if (++breaks <= 2) fragment.append(document.createElement("br"));
        continue;
      }
      breaks = 0;
      const element = document.createElement(node.tag);
      if (node.tag === "a" && /^(https?:\/\/|mailto:)/i.test(node.href || "")) {
        element.href = node.href;
        element.target = "_blank";
        element.rel = "noopener noreferrer";
      }
      if (node.tag === "td" || node.tag === "th") {
        if (node.colspan) element.colSpan = node.colspan;
        if (node.rowspan) element.rowSpan = node.rowspan;
      }
      if (node.children?.length) element.append(renderMailContent(node.children, images));
      fragment.append(element);
    }
  }
  return fragment;
}

function renderMailAttachments(row, attachments) {
  const section = document.createElement("section");
  section.className = "mail-attachments";
  const heading = document.createElement("h4");
  heading.textContent = attachments.length === 1 ? "1 Anhang" : `${attachments.length} Anhänge`;
  const list = document.createElement("ul");
  const viewer = document.createElement("div");
  viewer.id = "mail-attachment-preview";
  let activeButton = null;
  const base = `/api/documents/${row.id}/attachments`;
  const version = `v=${encodeURIComponent(row.version)}`;
  for (const attachment of attachments) {
    const item = document.createElement("li");
    const format = document.createElement("span");
    format.className = "mail-attachment-icon";
    format.innerHTML = icon(attachment.preview?.startsWith("image/") ? "image" : "file");
    format.setAttribute("aria-hidden", "true");
    const name = document.createElement("span");
    name.className = "mail-attachment-name";
    name.textContent = attachment.name;
    name.title = attachment.name;
    item.append(format, name);
    if (attachment.downloadable) {
      const url = `${base}/${attachment.id}?${version}`;
      const actions = document.createElement("div");
      actions.className = "row-actions";
      const download = document.createElement("a");
      download.href = url;
      download.download = attachment.name;
      download.className = "button icon-button";
      download.title = "Anhang herunterladen";
      download.setAttribute("aria-label", `${attachment.name} herunterladen`);
      download.innerHTML = icon("download");
      if (attachment.preview) {
        const button = document.createElement("button");
        button.className = "icon-button";
        button.type = "button";
        button.innerHTML = icon("eye");
        button.title = "Vorschau öffnen";
        button.setAttribute("aria-label", `${attachment.name} ansehen`);
        button.setAttribute("aria-expanded", "false");
        button.setAttribute("aria-controls", viewer.id);
        button.addEventListener("click", () => {
          activeButton?.setAttribute("aria-expanded", "false");
          viewer.replaceChildren();
          if (activeButton === button) {
            activeButton = null;
            return;
          }
          activeButton = button;
          button.setAttribute("aria-expanded", "true");
          showMailAttachment(viewer, attachment, url + "&preview=1", () => {
            viewer.replaceChildren();
            activeButton.setAttribute("aria-expanded", "false");
            activeButton.focus();
            activeButton = null;
          });
        });
        actions.append(button);
      }
      actions.append(download);
      item.append(actions);
    } else {
      const unavailable = document.createElement("small");
      unavailable.textContent = "In der Originalmail öffnen";
      name.append(unavailable);
    }
    list.append(item);
  }
  section.append(heading, list, viewer);
  return section;
}

function showMailAttachment(viewer, attachment, url, close) {
  const bar = document.createElement("div");
  bar.className = "mail-preview-toolbar";
  const title = document.createElement("strong");
  title.textContent = attachment.name;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "icon-button";
  button.innerHTML = icon("close");
  button.title = "Vorschau schließen";
  button.setAttribute("aria-label", button.title);
  button.addEventListener("click", close);
  bar.append(title, button);
  if (attachment.preview === "application/pdf") {
    const frame = document.createElement("iframe");
    frame.title = attachment.name;
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin allow-downloads allow-modals");
    frame.src = pdfViewerURL(url, attachment.name);
    viewer.replaceChildren(bar, frame);
  } else {
    const image = document.createElement("img");
    image.alt = attachment.name;
    image.src = url;
    image.addEventListener("error", () => {
      if (!image.isConnected) return;
      const status = document.createElement("p");
      status.className = "mail-status";
      status.textContent = "Vorschau nicht verfügbar.";
      image.replaceWith(status);
    });
    viewer.replaceChildren(bar, image);
  }
  viewer.scrollIntoView({block:"nearest"});
}

function pdfViewerURL(url, filename) {
  const query = new URLSearchParams({file:url});
  if (filename) query.set("name", filename);
  return `/assets/vendor/pdfjs/6.3.289-app1/web/viewer.html?${query}#zoom=page-fit`;
}

async function loadDetail(id, open = true) {
  if (detailRequest) return;
  const controller = new AbortController();
  detailRequest = controller;
  try {
    const row = await api("/api/documents/" + id, {signal:controller.signal});
    if (detailRequest !== controller || activeDocument !== id || !session) return;
    $("#document-title").textContent = row.name;
    $("#document-title").title = row.name;
    const locationLabel = $("#document-location");
    locationLabel.textContent = `${row.source} / ${row.path} · ${sizeLabel(row.size)}${row.pages ? ` · ${row.pages} ${row.pages === 1 ? "Seite" : "Seiten"}` : ""}`;
    locationLabel.title = locationLabel.textContent;
    const isPdf = row.extension === "pdf", isOffice = officeExtensions.has(row.extension), isMail = mailExtensions.has(row.extension);
    $("#document-dialog").classList.toggle("pdf-dialog", isPdf || isOffice);
    $("#document-dialog").classList.toggle("mail-dialog", isMail);
    $("#document-download").href = `/api/documents/${id}/download`;
    $("#document-download").download = row.name;
    $("#document-download").innerHTML = icon("download");
    $("#document-close").innerHTML = icon("close");
    const previewUrl = isPdf
      ? pdfViewerURL(`/api/documents/${id}/content?v=${row.version}`)
      : row.hasPreview ? `/api/documents/${id}/preview?v=${row.version}` : "";
    if (isOffice) {
      if (!$("#document-preview").dataset.url?.startsWith("office:")) launchOffice(id, "open");
    } else if (isMail) {
      showMailPreview($("#document-preview"), row);
    } else if ($("#document-preview").dataset.url !== previewUrl) {
      $("#document-preview").dataset.url = previewUrl;
      $("#document-preview").innerHTML = isPdf ? `<iframe id="document-pdf-viewer" src="${esc(previewUrl)}" title="PDF-Vorschau" allowfullscreen sandbox="allow-scripts allow-same-origin allow-downloads allow-modals"></iframe>` : previewUrl ? `<img src="${previewUrl}" alt="Dokumentvorschau">` : `<div class="document-placeholder">${icon("file")}<p>Keine Bildvorschau verfügbar.</p></div>`;
    }
    if (open && !$("#document-dialog").open) $("#document-dialog").showModal();
  } catch (error) {
    if (detailRequest === controller && activeDocument === id && session) {
      closeDocument();
      notice(error.message);
    }
  } finally {
    if (detailRequest === controller) detailRequest = null;
  }
}

async function launchOffice(id, mode) {
  if (officeRequest || activeDocument !== id) return;
  const preview = $("#document-preview"), edit = $("#document-edit");
  const launch = new AbortController();
  officeRequest = launch;
  edit.disabled = true;
  if (mode === "open") {
    preview.dataset.url = "office:open";
    preview.innerHTML = '<div class="document-placeholder" role="status">Office-Dokument wird geöffnet…</div>';
  }
  try {
    const result = await api("/api/office/session", {method:"POST",body:JSON.stringify({id,mode}),signal:launch.signal});
    if (officeRequest !== launch || activeDocument !== id || !session) return;
    const frame = document.createElement("iframe");
    frame.id = frame.name = "document-office-viewer";
    frame.title = result.mode === "edit" ? "Euro-Office-Editor" : "Euro-Office-Vorschau";
    frame.setAttribute("allowfullscreen", "");
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin allow-forms allow-downloads allow-modals");
    const editorURL = new URL(result.url);
    const editorOrigin = editorURL.origin;
    frame.addEventListener("load", () => {
      if (frame.contentDocument?.URL === "about:blank") return;
      if (editorOrigin === location.origin && frame.contentDocument?.location.pathname !== editorURL.pathname) return;
      frame.contentWindow.postMessage(JSON.stringify({MessageId:"Host_PostmessageReady",SendTime:Date.now(),Values:{}}), editorOrigin);
    });
    const form = document.createElement("form");
    form.method = "POST";
    form.action = result.url;
    form.target = frame.name;
    form.hidden = true;
    for (const [name,value] of [["access_token",result.token],["access_token_ttl",result.expires]]) {
      const field = document.createElement("input");
      field.type = "hidden"; field.name = name; field.value = value;
      form.append(field);
    }
    preview.dataset.url = "office:" + result.mode;
    officeOrigin = editorOrigin;
    preview.replaceChildren(frame, form);
    form.submit();
    form.remove();
    edit.hidden = !result.showEditButton;
  } catch (error) {
    if (officeRequest !== launch || !session) return;
    if (mode === "open") preview.textContent = error.message;
    else notice(error.message);
  } finally {
    if (officeRequest === launch) { officeRequest = null; edit.disabled = false; }
  }
}

window.addEventListener("message", event => {
  if (!officeOrigin || event.origin !== officeOrigin || event.source !== $("#document-office-viewer")?.contentWindow) return;
  let message = event.data;
  if (typeof message === "string") {
    try { message = JSON.parse(message); } catch (_) { return; }
  }
  if (message?.MessageId === "UI_Close") closeDocument();
});
window.addEventListener("hashchange", syncDocumentRoute);
$("#document-dialog").addEventListener("cancel", event => { event.preventDefault(); closeDocument(); });
$("#document-close").addEventListener("click", closeDocument);
$("#document-edit").addEventListener("click", () => launchOffice(activeDocument, "edit"));
$("#document-copy-link").addEventListener("click", async () => {
  if (!activeDocument) return;
  try {
    await navigator.clipboard.writeText(new URL("/" + documentHash(activeDocument), location.origin).href);
    notice("Dokumentlink kopiert.");
  } catch (_) {
    notice("Den Dokumentlink können Sie aus der Adressleiste kopieren.");
  }
});
$("#documents").addEventListener("click", event => {
  const button = event.target.closest("[data-document]");
  if (!button) return;
  const hash = documentHash(button.dataset.document);
  if (location.hash !== hash) history.pushState({documentDialog:true}, "", hash);
  syncDocumentRoute();
});
$("#documents").addEventListener("error", event => { if (event.target.tagName === "IMG") event.target.hidden = true; }, true);
$("#documents").addEventListener("load", event => {
  if (event.target.matches(".office-thumbnail, .mail-thumbnail")) {
    event.target.classList.add("loaded");
    event.target.previousElementSibling?.remove();
  }
}, true);
$("#document-search").addEventListener("submit", event => { event.preventDefault(); startSearch(); });
$("#search-query").addEventListener("input", () => startSearch(200));
for (const id of ["search-scope", "source-filter", "type-filter", "sort-filter"]) $("#" + id).addEventListener("change", () => startSearch());
$("#reset-filters").addEventListener("click", () => {
  initialFilters = null;
  $("#search-query").value = "";
  $("#search-scope").value = "all";
  $("#source-filter").value = "";
  $("#type-filter").value = "";
  startSearch();
});
$("#retry-search").addEventListener("click", () => loadDocuments({append:Boolean(nextCursor)}));
for (const [id,mode] of [["view-grid",false],["view-list",true]]) $("#" + id).addEventListener("click", () => {
  $("#documents").classList.toggle("document-list", mode);
  $("#view-grid").setAttribute("aria-pressed", String(!mode)); $("#view-list").setAttribute("aria-pressed", String(mode));
});
const stickyControls = new ResizeObserver(entries => {
  for (const {target, borderBoxSize} of entries) {
    const height = borderBoxSize?.[0]?.blockSize ?? target.getBoundingClientRect().height;
    const property = target.id === "document-search" ? "--portal-search-height" : "--portal-filter-height";
    $("#portal-view").style.setProperty(property, `${height}px`);
  }
});
stickyControls.observe($("#document-search"), {box:"border-box"});
stickyControls.observe($(".portal-filters"), {box:"border-box"});
$("#login-form").addEventListener("submit", async event => {
  event.preventDefault(); const form = event.currentTarget, button = form.querySelector("button");
  $("#login-error").hidden = true; button.disabled = true;
  try { const data = new FormData(form); const value = await api("/api/login", {method:"POST",body:JSON.stringify({username:data.get("username"),password:data.get("password")})}); form.reset(); showFiles(value); }
  catch (error) { $("#login-error").textContent = error.message; $("#login-error").hidden = false; }
  finally { button.disabled = false; }
});
$("#logout").addEventListener("click", async () => { try { await api("/api/logout", {method:"POST",body:"{}"}); } finally { showLogin(); } });
api("/api/session").then(showFiles).catch(showLogin);
