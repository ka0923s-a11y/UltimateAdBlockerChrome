// Toolbar popup: turn UltimateBlocker off (or back on) for the current site.
const language = navigator.language || "";
const t = /^ja/i.test(language)
  ? {
      on: "このサイトで広告をブロックしています",
      off: "このサイトではUltimateBlockerがオフです",
      turnOff: "このサイトでオフにする",
      turnOn: "再びオンにする",
      working: "設定を保存しています…",
      reloaded: "ページを再読み込みしました。",
      blocked: "このページでブロック: ",
      unsupported: "このページではUltimateBlockerは動作しません。",
      error: "変更できませんでした。",
    }
  : /^(ru|uk|be)/i.test(language)
    ? {
        on: "UltimateBlocker блокирует рекламу на этом сайте",
        off: "UltimateBlocker выключен на этом сайте",
        turnOff: "Выключить на этом сайте",
        turnOn: "Включить снова",
        working: "Сохранение настройки…",
        reloaded: "Страница перезагружена.",
        blocked: "Заблокировано здесь: ",
        unsupported: "На этой странице UltimateBlocker не работает.",
        error: "Не удалось изменить настройку.",
      }
    : {
        on: "UltimateBlocker is blocking ads on this site",
        off: "UltimateBlocker is off on this site",
        turnOff: "Turn off on this site",
        turnOn: "Turn back on",
        working: "Saving setting…",
        reloaded: "Page reloaded.",
        blocked: "Blocked on this page: ",
        unsupported: "UltimateBlocker doesn't work on this page.",
        error: "That didn't work.",
      };

const $ = (id) => document.getElementById(id);

function render(site, off) {
  $("site").textContent = site;
  $("status").textContent = off ? t.off : t.on;
  $("status").className = "status " + (off ? "off" : "on");
  const button = $("toggle");
  button.hidden = false;
  button.disabled = false;
  button.textContent = off ? t.turnOn : t.turnOff;
  button.className = off ? "" : "secondary";
}

async function main() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  let host = "";
  try { host = new URL(tab?.url || "").hostname.toLowerCase().replace(/\.$/, ""); } catch {}
  if (!host || !/^https?:/.test(tab?.url || "")) {
    $("site").textContent = "";
    $("status").textContent = t.unsupported;
    return;
  }
  const state = await browser.runtime.sendMessage({ type: "chrome-get-site", host });
  if (!state?.ok) {
    $("site").textContent = host;
    $("status").textContent = t.error;
    return;
  }
  let off = state.off;
  render(state.site, off);
  const countInfo = await browser.runtime.sendMessage({ type: "chrome-get-count", tabId: tab.id }).catch(() => null);
  if (countInfo?.count) {
    $("count").textContent = t.blocked + countInfo.count;
  }
  $("toggle").onclick = async () => {
    $("toggle").disabled = true;
    $("note").textContent = t.working;
    const res = await browser.runtime.sendMessage({ type: "chrome-set-site", host, off: !off }).catch(() => null);
    if (!res?.ok) {
      $("note").textContent = t.error;
      $("toggle").disabled = false;
      return;
    }
    off = res.off;
    render(res.site, off);
    await browser.runtime.sendMessage({ type: "clear-site-cache", host }).catch(() => {});
    await browser.tabs.reload(tab.id).catch(() => {});
    $("note").textContent = t.reloaded;
  };
}

main().catch(() => { $("status").textContent = t.error; });
