// Impedit - редактор идентификаторов образа (ISO9660 / Joliet / UDF), чистый WinAPI.
// Визуальные стили: манифест Common-Controls 6 (Impedit.manifest, вшит через Impedit.rc).
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <tuple>
#include <array>
#include <atomic>
#include <exception>
#include <algorithm>

typedef uint64_t u64; typedef uint32_t u32; typedef uint16_t u16;
typedef std::vector<uint8_t> Bytes;
typedef std::wstring ws;
static const u64 S = 2048;
static const DWORD kStepDelayMs = 30;   // косметическая пауза между шагами записи сектора (0 = без пауз)

// ---------------------------------------------------------------- вспомогательное
static ws Fmt(const wchar_t* f, ...) {
    wchar_t b[1024]; va_list a; va_start(a, f); _vsnwprintf(b, 1023, f, a); va_end(a); b[1023] = 0; return b;
}
static ws Err(const wchar_t* what) {
    DWORD e = GetLastError(); wchar_t* m = 0;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, 0, e, 0, (LPWSTR)&m, 0, 0);
    ws r = ws(what) + L": " + (m ? m : L"неизвестная ошибка");
    if (m) LocalFree(m);
    while (!r.empty() && (r.back() == L'\n' || r.back() == L'\r' || r.back() == L' ')) r.pop_back();
    if (e == ERROR_ACCESS_DENIED || e == ERROR_WRITE_PROTECT) r += L" Проверьте атрибут «только чтение» и права доступа.";
    if (e == ERROR_SHARING_VIOLATION) r += L" Файл используется другой программой.";
    return r;
}
static uint8_t B(const Bytes& b, size_t o) { return o < b.size() ? b[o] : 0; }
static u16 u16r(const Bytes& b, size_t o) { return (u16)(B(b, o) | B(b, o + 1) << 8); }
static u32 u32r(const Bytes& b, size_t o) { return u16r(b, o) | (u32)u16r(b, o + 2) << 16; }
static std::string str(const Bytes& b, size_t o, size_t n) { std::string s; for (size_t i = 0; i < n; i++) s += (char)B(b, o + i); return s; }
static u16 crc16(const Bytes& b, size_t s, size_t n) {
    u32 c = 0;
    for (size_t i = s; i < s + n; i++) {
        c ^= (u32)B(b, i) << 8;
        for (int k = 0; k < 8; k++) c = ((c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1) & 0xffff;
    }
    return (u16)c;
}
static uint8_t tagSum(const Bytes& b) { u32 s = 0; for (int i = 0; i < 16; i++) if (i != 4) s += B(b, i); return s & 255; }
static bool valid(const Bytes& b, u32 id) {
    return b.size() >= 16 && u16r(b, 0) == id && tagSum(b) == b[4] &&
           16u + u16r(b, 10) <= b.size() && crc16(b, 16, u16r(b, 10)) == u16r(b, 8);
}
static void seal(Bytes& b) { u16 c = crc16(b, 16, u16r(b, 10)); b[8] = c & 255; b[9] = c >> 8; b[4] = tagSum(b); }

static Bytes rd(HANDLE h, u64 off, size_t n) {
    Bytes b(n); LARGE_INTEGER li; li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, 0, FILE_BEGIN)) throw Err(L"Ошибка позиционирования");
    size_t tot = 0;
    while (tot < n) {
        DWORD g = 0, ask = (DWORD)std::min<size_t>(n - tot, 1u << 24);
        if (!ReadFile(h, b.data() + tot, ask, &g, 0)) throw Err(L"Ошибка чтения");
        if (!g) break;
        tot += g;
    }
    b.resize(tot); return b;
}

// ---------------------------------------------------------------- сообщения из рабочих потоков
static HWND g_hwnd;
struct Prog { int mode, cur, all; ws text; };
// mode: 0 прогресс, 2 запись завершена, 3 ошибка, 4 чтение завершено
static std::atomic<bool> g_throttle(false); static std::atomic<ULONGLONG> g_last(0);
static void Post(int mode, double cur, double all, const wchar_t* fmt, ...) {
    if (mode == 0 && g_throttle) { ULONGLONG t = GetTickCount64(); if (t - g_last < 25 && cur > 0 && cur < 1) return; g_last = t; }
    wchar_t b[1024]; va_list a; va_start(a, fmt); _vsnwprintf(b, 1023, fmt, a); va_end(a); b[1023] = 0;
    PostMessageW(g_hwnd, WM_APP + 1, 0, (LPARAM) new Prog{ mode, (int)(cur * 1000), (int)(all * 1000), b });
}

// ---------------------------------------------------------------- модель образа
struct Sec { u64 off; Bytes b; int at; ws name; bool udf; bool joliet; };
struct Info { std::vector<Sec> iso, udf; std::vector<ws> warn; };
struct Field { const wchar_t* name; u32 off, len; };
static const Field F[5] = {
    {L"System", 8, 32}, {L"Publisher", 318, 128}, {L"Data Preparer", 446, 128},
    {L"Application", 574, 128}, {L"Implementation (смещение 883)", 883, 128} };
static bool wide(const Sec& v, int key) { return v.joliet && (key != 4 || (!B(v.b, 883) && B(v.b, 884) > 0)); }

static void scan(HANDLE h, u64 size, Info& I) {
    // Прогресс чтения: A ISO 0-10%, B Anchor 10-15%, C VDS 15-40%, D LVID 40-45%, E каталоги 45-100%
    auto R = [&](double base, double w, double f, const wchar_t* t, u64 n) { Post(0, f, base + w * f, t, (unsigned)n); };
    auto sec = [&](u64 n, u64 c = 1) { return rd(h, n * S, (size_t)(c * S)); };
    for (u64 n = 16; n < 64 && (n + 1) * S <= size; n++) {
        R(0, .10, (n - 16) / 48.0, L"Чтение дескрипторов ISO9660: сектор 0x%04X", n);
        Bytes b = sec(n);
        if (str(b, 1, 5) != "CD001" || B(b, 0) == 255) break;
        std::string e = str(b, 88, 3);
        bool jol = B(b, 0) == 2 && (e == "%/@" || e == "%/C" || e == "%/E");
        if (B(b, 0) == 1 || jol) I.iso.push_back({ n * S, b, 0, L"", false, jol });
    }
    Bytes anchor; bool haveA = false; int64_t sz = (int64_t)(size / S); int ci = 0;
    for (int64_t n : { (int64_t)256, sz - 1, sz - 257 }) {
        R(.10, .05, ci++ / 3.0, L"Поиск UDF Anchor: сектор 0x%04X", n < 0 ? 0 : n);
        if (n < 0 || (u64)(n + 1) * S > size) continue;
        Bytes b = sec(n); if (valid(b, 2)) { anchor = b; haveA = true; break; }
    }
    if (!haveA) return;
    std::set<u64> seen;
    auto add = [&](u64 n, const Bytes& b, int at, const wchar_t* name) { I.udf.push_back({ n * S, b, at, name, true, false }); };
    Bytes lvd; bool haveL = false, haveP = false; u32 part = 0; int j = 0;
    for (int hh : { 16, 24 }) {
        u32 len = u32r(anchor, hh), loc = u32r(anchor, hh + 4);
        for (u32 i = 0; i < len / S && i < 64; i++) {
            u64 n = (u64)loc + i;
            R(.15, .25, (j + i / 64.0) / 2, L"Чтение дескрипторов UDF: сектор 0x%04X", n);
            Bytes b = sec(n); u32 t = u16r(b, 0);
            if (!valid(b, t)) continue;
            if (t == 8) break;
            if (seen.count(n)) continue;
            seen.insert(n);
            if (t == 1) add(n, b, 388, L"Primary Volume Descriptor");
            if (t == 4) add(n, b, 352, L"Implementation Use Descriptor");
            if (t == 5) { add(n, b, 196, L"Partition Descriptor"); if (!haveP) { part = u32r(b, 188); haveP = true; } }
            if (t == 6) { add(n, b, 272, L"Logical Volume Descriptor"); if (!haveL) { lvd = b; haveL = true; } }
        }
        j++;
    }
    if (!haveL || !haveP) { I.warn.push_back(L"Структура UDF неполная: нет Logical Volume или Partition Descriptor."); return; }
    { u64 n = u32r(lvd, 436); u32 len = u32r(lvd, 432);
      for (u32 i = 0; i < len / S && i < 64; i++) {
          R(.40, .05, i / 64.0, L"Чтение Logical Volume Integrity: сектор 0x%04X", n + i);
          Bytes b = sec(n + i); if (!valid(b, 9)) break;
          int at = 80 + 8 * (int)u32r(b, 72);
          if (u32r(b, 76) >= 32) add(n + i, b, at, L"Logical Volume Integrity");
      } }
    Bytes fsd = sec((u64)part + u32r(lvd, 252));
    if (!valid(fsd, 256)) { I.warn.push_back(L"Не найден File Set Descriptor: каталоги UDF не обойдены."); return; }
    std::vector<u32> queue{ u32r(fsd, 404) }; std::set<u32> done;
    while (!queue.empty()) {
        u32 lbn = queue.back(); queue.pop_back();
        if (done.count(lbn)) continue;
        done.insert(lbn);
        R(.45, .55, (double)done.size() / (done.size() + queue.size() + 1), L"Обход каталогов UDF: блок 0x%04X", (u64)part + lbn);
        Bytes fe = sec((u64)part + lbn);
        if (!valid(fe, 261)) { I.warn.push_back(L"Пропущена запись файла в блоке " + std::to_wstring(lbn) + L" (повреждён тег)."); continue; }
        add((u64)part + lbn, fe, 128, L"File Entry");
        if (B(fe, 27) != 4) continue;
        int kind = u16r(fe, 34) & 7; size_t start = 176 + u32r(fe, 168), alen = u32r(fe, 172);
        Bytes ad; for (size_t i = start; i < start + alen && i < fe.size(); i++) ad.push_back(fe[i]);
        Bytes data;
        if (kind == 3) data = ad;
        else if (kind < 2) {
            int64_t step = kind ? 16 : 8; int hops = 0;
            for (int64_t o = 0; o + step <= (int64_t)ad.size(); o += step) {
                u32 raw = u32r(ad, o), l = raw & 0x3fffffff, type = raw >> 30; u64 p = (u64)part + u32r(ad, o + 4);
                if (!l) break;
                if (type == 3) {
                    Bytes x = sec(p); if (!valid(x, 258) || ++hops > 999) break;
                    u32 xl = u32r(x, 20); Bytes na;
                    for (size_t i = 24; i < 24 + xl && i < x.size(); i++) na.push_back(x[i]);
                    ad = na; o = -step; continue;
                }
                if (type == 0 && l < (64u << 20)) { Bytes d = rd(h, p * S, l); data.insert(data.end(), d.begin(), d.end()); }
            }
        } else I.warn.push_back(L"Неизвестный тип размещения в блоке " + std::to_wstring(lbn) + L".");
        for (size_t o = 0; o + 38 <= data.size() && u16r(data, o) == 257;) {
            uint8_t c = data[o + 18], fl = data[o + 19]; u16 iu = u16r(data, o + 36);
            if (!(c & 12)) queue.push_back(u32r(data, o + 24));
            o += (38 + fl + iu + 3) & ~(size_t)3;
        }
    }
}

// ---------------------------------------------------------------- записи и группы
struct Ent { const Sec* s; int key; ws where, field, value; int max; };
struct Group { ws where, field, value, newv; int max; std::vector<int> all; };
static Info g_info; static std::vector<Ent> g_ents; static std::vector<Group> g_groups;

static ws isoValue(const Sec& v, int key) {
    u32 o = F[key].off, n = F[key].len; ws s;
    if (wide(v, key)) for (u32 i = 0; i + 1 < n; i += 2) s += (wchar_t)(B(v.b, o + i) << 8 | B(v.b, o + i + 1));
    else for (u32 i = 0; i < n; i++) s += (wchar_t)B(v.b, o + i);
    if (key == 4) { size_t z = s.find(L'\0'); if (z != ws::npos) s.resize(z); }
    while (!s.empty() && (s.back() == 0 || iswspace(s.back()))) s.pop_back();
    return s;
}
static void buildEntries() {
    g_ents.clear(); g_groups.clear();
    for (auto& v : g_info.iso) for (int k = 0; k < 5; k++)
        g_ents.push_back({ &v, k, v.joliet ? L"Joliet" : L"ISO9660", F[k].name, isoValue(v, k), (int)F[k].len / (wide(v, k) ? 2 : 1) });
    for (auto& r : g_info.udf) {
        ws s; for (int i = 0; i < 23; i++) s += (wchar_t)B(r.b, r.at + 1 + i);
        while (!s.empty() && s.back() == 0) s.pop_back();
        g_ents.push_back({ &r, -1, L"UDF: " + r.name, L"Implementation", s, 23 });
    }
    std::map<std::tuple<ws, ws, ws, int>, int> m;
    for (int i = 0; i < (int)g_ents.size(); i++) {
        auto& e = g_ents[i]; auto k = std::make_tuple(e.where, e.field, e.value, e.max);
        auto it = m.find(k);
        if (it == m.end()) { m[k] = (int)g_groups.size(); g_groups.push_back({ e.where, e.field, e.value, e.value, e.max, {} }); it = m.find(k); }
        g_groups[it->second].all.push_back(i);
    }
}
static void applyEdit(Bytes& b, const Ent& e, const ws& v) {
    if (e.s->udf) {
        for (int i = 0; i < 23; i++) b[e.s->at + 1 + i] = 0;
        for (size_t i = 0; i < v.size(); i++) b[e.s->at + 1 + i] = (uint8_t)v[i];
    } else {
        bool w = wide(*e.s, e.key); u32 o = F[e.key].off;
        for (int i = 0; i < e.max; i++) {
            uint8_t c = i < (int)v.size() ? (uint8_t)v[i] : (e.key == 4 ? 0 : 32);
            if (w) { b[o + 2 * i] = 0; b[o + 2 * i + 1] = c; } else b[o + i] = c;
        }
    }
}
static Sec* findSec(u64 off) {
    for (auto& s : g_info.iso) if (s.off == off) return &s;
    for (auto& s : g_info.udf) if (s.off == off) return &s;
    return 0;
}

// ---------------------------------------------------------------- рабочие потоки
static ws g_path; static u64 g_size;
static DWORD WINAPI ScanThread(LPVOID) {
    try {
        g_throttle = true;
        HANDLE h = CreateFileW(g_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, 0);
        if (h == INVALID_HANDLE_VALUE) throw Err(L"Не удалось открыть файл");
        LARGE_INTEGER sz; if (!GetFileSizeEx(h, &sz)) { ws e = Err(L"Не удалось получить размер файла"); CloseHandle(h); throw e; }
        g_size = (u64)sz.QuadPart; g_info = Info();
        if (g_size < 17 * S) { CloseHandle(h); throw ws(L"Файл слишком мал для образа ISO9660/UDF (меньше 17 секторов)."); }
        if (g_size % S) g_info.warn.push_back(L"Размер файла не кратен 2048 байтам - возможно, образ обрезан или это не ISO.");
        try { scan(h, g_size, g_info); } catch (...) { CloseHandle(h); throw; }
        CloseHandle(h); g_throttle = false;
        Post(4, 1, 1, L"Образ прочитан.");
    } catch (ws& e) { g_throttle = false; Post(3, 1, 1, L"%s", e.c_str());
    } catch (std::exception& e) { g_throttle = false; Post(3, 1, 1, L"Внутренняя ошибка: %hs", e.what());
    } catch (...) { g_throttle = false; Post(3, 1, 1, L"Неизвестная внутренняя ошибка при чтении образа."); }
    return 0;
}

struct Plan { u64 off; Bytes orig, buf; bool udf; std::vector<std::pair<const Ent*, ws>> ed; };
struct Job { ws path; u64 size; std::vector<Plan> plans; };
static Job* g_job;

static void writeAt(HANDLE h, u64 off, const Bytes& b) {
    LARGE_INTEGER li; li.QuadPart = (LONGLONG)off; DWORD w;
    if (!SetFilePointerEx(h, li, 0, FILE_BEGIN) || !WriteFile(h, b.data(), (DWORD)b.size(), &w, 0) || w != b.size())
        throw Err(L"Ошибка записи");
}
static DWORD WINAPI SaveThread(LPVOID) {
    Job* J = g_job; HANDLE h = INVALID_HANDLE_VALUE; size_t written = 0;
    try {
        g_throttle = false;
        h = CreateFileW(J->path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
        if (h == INVALID_HANDLE_VALUE) throw Err(L"Не удалось открыть образ для записи");
        LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
        if ((u64)sz.QuadPart != J->size) throw ws(L"Размер файла изменился с момента чтения. Откройте образ заново.");
        size_t N = J->plans.size();
        for (size_t k = 0; k < N; k++) {                           // 0-10%: сверка исходных секторов
            Plan& pl = J->plans[k]; unsigned sn = (unsigned)(pl.off / S);
            Post(0, (double)k / N, .10 * k / N, L"Проверка сектора перед записью: 0x%04X", sn);
            if (pl.orig.size() != S || rd(h, pl.off, S) != pl.orig)
                throw ws(Fmt(L"Сектор 0x%04X изменился с момента чтения. Откройте образ заново.", sn));
        }
        for (size_t k = 0; k < N; k++) {                           // 10-85%: правка
            Plan& pl = J->plans[k]; unsigned sn = (unsigned)(pl.off / S);
            auto rep = [&](double f, const wchar_t* t) { Post(0, f, .10 + .75 * (k + f) / N, t, sn); if (kStepDelayMs) Sleep(kStepDelayMs); };
            rep(0.0, L"Редактирование сектора: 0x%04X");
            for (auto& x : pl.ed) applyEdit(pl.buf, *x.first, x.second);
            if (pl.udf) { rep(0.33, L"Пересчёт CRC сумм... для сектора 0x%04X"); seal(pl.buf); }
            rep(0.66, L"Запись сектора: 0x%04X");
            writeAt(h, pl.off, pl.buf); written++;
            rep(1.0, L"Сектор 0x%04X готов");
        }
        if (!FlushFileBuffers(h)) throw Err(L"Не удалось сбросить данные на диск");
        for (size_t k = 0; k < N; k++) {                           // 85-100%: проверка
            Plan& pl = J->plans[k];
            Post(0, (double)k / N, .85 + .15 * k / N, L"Проверка записанного сектора: 0x%04X", (unsigned)(pl.off / S));
            if (rd(h, pl.off, pl.buf.size()) != pl.buf) throw ws(Fmt(L"Проверка не пройдена в секторе 0x%04X.", (unsigned)(pl.off / S)));
        }
        CloseHandle(h); Post(2, 1, 1, L"Изменения записаны и проверены.");
    } catch (ws& m) {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (written) m += L" Образ мог быть изменён частично.";
        Post(3, 1, 1, L"%s", m.c_str());
    } catch (std::exception& e) {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        Post(3, 1, 1, L"Внутренняя ошибка: %hs%s", e.what(), written ? L" Образ мог быть изменён частично." : L"");
    } catch (...) {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        Post(3, 1, 1, L"Неизвестная внутренняя ошибка при записи.%s", written ? L" Образ мог быть изменён частично." : L"");
    }
    return 0;
}

// ---------------------------------------------------------------- интерфейс
enum { ID_OPEN = 100, ID_PATH, ID_LIST, ID_LBLUDF, ID_UDF, ID_ALL, ID_SAVE, ID_HINT, ID_LOG, ID_SB };
enum { K_INFO = 0, K_WARN = 1, K_ERR = 2, K_OK = 3 };
enum { WM_TBCREATED_ = WM_APP + 2, WM_EDITLOST = WM_APP + 3, WM_STARTOPEN = WM_APP + 4 };
static HFONT g_font, g_bold; static ITaskbarList3* g_tb; static UINT g_tbMsg; static int g_dpi = 96;
static int g_mode = 0;                         // 0 ожидание, 1 чтение, 2 запись
static bool g_noAsk = false; static ws g_startPath;
static std::vector<int> g_logTypes;
static HWND g_sb, g_pw, g_pTitle, g_pLblAll, g_pBarAll, g_pLblCur, g_pBarCur, g_edit; static int g_editRow = -1;
static WNDPROC g_editOld;
#define D(id) GetDlgItem(g_hwnd, id)
static int P(int v) { return MulDiv(v, g_dpi, 96); }

static ws Txt(HWND w) { int n = GetWindowTextLengthW(w); ws s(n + 1, 0); GetWindowTextW(w, &s[0], n + 1); s.resize(n); return s; }
static bool okAscii(const ws& s) { for (wchar_t c : s) if (c < 0x20 || c > 0x7e) return false; return true; }
static bool changed() { for (auto& g : g_groups) if (g.newv != g.value) return true; return false; }
static int countChanged() { int n = 0; for (auto& g : g_groups) if (g.newv != g.value) n++; return n; }
static HICON StockIcon(LPCWSTR id) { int s = GetSystemMetrics(SM_CXSMICON); return (HICON)LoadImageW(0, id, IMAGE_ICON, s, s, LR_SHARED); }

// --- панель задач
static TBPFLAG g_tbFlag = TBPF_NOPROGRESS; static int g_tbVal = 0, g_tbKind = K_INFO;
static void TBApply() {
    if (!g_tb) return;
    g_tb->SetProgressState(g_hwnd, g_tbFlag);
    if (g_tbFlag != TBPF_NOPROGRESS && g_tbFlag != TBPF_INDETERMINATE) g_tb->SetProgressValue(g_hwnd, g_tbVal, 1000);
    g_tb->SetOverlayIcon(g_hwnd, g_tbKind == K_ERR ? StockIcon(IDI_ERROR) : g_tbKind == K_WARN ? StockIcon(IDI_WARNING) : 0,
                         g_tbKind == K_ERR ? L"Ошибка" : g_tbKind == K_WARN ? L"Предупреждение" : L"");
}
static void TBSet(TBPFLAG f, int v, int kind) { g_tbFlag = f; g_tbVal = v; g_tbKind = kind; TBApply(); }
static void TBVal(int v) { g_tbVal = v; if (g_tb && g_tbFlag == TBPF_NORMAL) g_tb->SetProgressValue(g_hwnd, v, 1000); }

// --- сообщения пользователю
static int Dlg(HWND owner, const wchar_t* main, const ws& content, PCWSTR icon, TASKDIALOG_COMMON_BUTTON_FLAGS btns, bool* verif = 0, const wchar_t* vtext = 0) {
    TASKDIALOGCONFIG c = {}; c.cbSize = sizeof c; c.hwndParent = owner; c.hInstance = 0;
    c.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
    c.dwCommonButtons = btns; c.pszWindowTitle = L"Impedit"; c.pszMainIcon = icon; c.pszMainInstruction = main; c.pszContent = content.c_str();
    if (verif) c.pszVerificationText = vtext;
    int r = 0; BOOL v = FALSE;
    if (FAILED(TaskDialogIndirect(&c, &r, 0, &v))) r = MessageBoxW(owner, content.c_str(), L"Impedit", MB_OKCANCEL);
    if (verif) *verif = v != FALSE;
    return r;
}
static void AddCol(HWND lv, int i, const wchar_t* t, int w) {
    LVCOLUMNW c = {}; c.mask = LVCF_TEXT | LVCF_WIDTH; c.pszText = (LPWSTR)t; c.cx = P(w); ListView_InsertColumn(lv, i, &c);
}
static void SetRow(HWND lv, int i, std::initializer_list<ws> cols) {
    int c = 0;
    for (auto& s : cols) {
        if (c == 0) { LVITEMW it = {}; it.mask = LVIF_TEXT; it.iItem = i; it.pszText = (LPWSTR)s.c_str(); ListView_InsertItem(lv, &it); }
        else ListView_SetItemText(lv, i, c, (LPWSTR)s.c_str());
        c++;
    }
}
static void SetStatus(int kind, const ws& t) {
    SendMessageW(g_sb, SB_SETTEXTW, 0, (LPARAM)t.c_str());
    SendMessageW(g_sb, SB_SETICON, 0, (LPARAM)(kind == K_ERR ? StockIcon(IDI_ERROR) : kind == K_WARN ? StockIcon(IDI_WARNING) : 0));
}
static void Log(int type, const ws& msg) {
    SYSTEMTIME t; GetLocalTime(&t); wchar_t ts[16]; swprintf(ts, 16, L"%02d:%02d:%02d", t.wHour, t.wMinute, t.wSecond);
    const wchar_t* st = type == K_ERR ? L"Error" : type == K_WARN ? L"Warning" : type == K_OK ? L"OK" : L"Info";
    HWND lv = D(ID_LOG); int i = ListView_GetItemCount(lv);
    SetRow(lv, i, { st, ts, msg }); g_logTypes.push_back(type); ListView_EnsureVisible(lv, i, FALSE);
}
static void UpdateUi() {
    EnableWindow(D(ID_SAVE), g_mode == 0 && changed());
    EnableWindow(D(ID_OPEN), g_mode == 0);
    ws t = g_groups.empty() ? ws() : Fmt(L"Групп значений: %d. Изменено: %d.", (int)g_groups.size(), countChanged());
    if (g_mode == 0 && !t.empty()) SetStatus(K_INFO, t);
}
static void FillList() {
    HWND lv = D(ID_LIST); ListView_DeleteAllItems(lv);
    for (int i = 0; i < (int)g_groups.size(); i++) {
        auto& g = g_groups[i];
        SetRow(lv, i, { g.where, g.field, g.newv.empty() ? L"(пусто)" : g.newv, g.value.empty() ? L"(пусто)" : g.value, std::to_wstring(g.all.size()) });
    }
}
static void RefreshRow(int i) {
    auto& g = g_groups[i]; HWND lv = D(ID_LIST);
    ListView_SetItemText(lv, i, 2, (LPWSTR)(g.newv.empty() ? L"(пусто)" : g.newv.c_str()));
    ListView_RedrawItems(lv, i, i); UpdateUi();
}

// --- панель задач/ошибки/предупреждения
static void HideProgress();
static void Fail(const ws& text) {
    bool vis = g_pw && IsWindowVisible(g_pw);
    if (vis) { SendMessageW(g_pBarAll, PBM_SETSTATE, PBST_ERROR, 0); SendMessageW(g_pBarCur, PBM_SETSTATE, PBST_ERROR, 0); }
    TBSet(TBPF_ERROR, 1000, K_ERR); Log(K_ERR, text); SetStatus(K_ERR, text);
    Dlg(vis ? g_pw : g_hwnd, L"Ошибка", text, TD_ERROR_ICON, TDCBF_OK_BUTTON);
    if (vis) HideProgress();
    g_mode = 0; UpdateUi(); SetStatus(K_ERR, text);
}

// --- окно процесса (отдельное, принадлежит главному, закрыть нельзя)
static LRESULT CALLBACK PWProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CLOSE: return 0;
    case WM_SYSCOMMAND:
        if ((w & 0xFFF0) == SC_CLOSE) return 0;
        if ((w & 0xFFF0) == SC_MINIMIZE) { ShowWindow(g_hwnd, SW_MINIMIZE); return 0; }   // сворачиваем всё приложение
        break;
    case WM_CTLCOLORSTATIC: SetBkColor((HDC)w, GetSysColor(COLOR_WINDOW)); SetTextColor((HDC)w, GetSysColor(COLOR_WINDOWTEXT)); return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    return DefWindowProcW(h, m, w, l);
}
static void CreateProgressWindow() {
    WNDCLASSW wc = {}; wc.lpfnWndProc = PWProc; wc.hInstance = GetModuleHandleW(0); wc.hCursor = LoadCursor(0, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); wc.lpszClassName = L"ImpeditProgress"; wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    RegisterClassW(&wc);
    RECT r = { 0, 0, P(500), P(150) }; DWORD st = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    AdjustWindowRectEx(&r, st, FALSE, 0);
    g_pw = CreateWindowExW(0, wc.lpszClassName, L"Impedit", st, 0, 0, r.right - r.left, r.bottom - r.top, g_hwnd, 0, wc.hInstance, 0);
    EnableMenuItem(GetSystemMenu(g_pw, FALSE), SC_CLOSE, MF_BYCOMMAND | MF_GRAYED);
    auto C = [&](const wchar_t* cls, DWORD st2, int x, int y, int w, int h2) {
        HWND c = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | st2, P(x), P(y), P(w), P(h2), g_pw, 0, wc.hInstance, 0);
        SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE); return c; };
    g_pTitle = C(L"STATIC", SS_LEFT, 16, 12, 468, 20); SendMessageW(g_pTitle, WM_SETFONT, (WPARAM)g_bold, TRUE);
    g_pLblAll = C(L"STATIC", SS_ENDELLIPSIS, 16, 40, 468, 18); g_pBarAll = C(PROGRESS_CLASSW, PBS_SMOOTH, 16, 60, 468, 18);
    g_pLblCur = C(L"STATIC", SS_ENDELLIPSIS, 16, 88, 468, 18); g_pBarCur = C(PROGRESS_CLASSW, PBS_SMOOTH, 16, 108, 468, 18);
    SendMessageW(g_pBarAll, PBM_SETRANGE32, 0, 1000); SendMessageW(g_pBarCur, PBM_SETRANGE32, 0, 1000);
}
static void ShowProgress(const wchar_t* title) {
    SetWindowTextW(g_pTitle, title); SetWindowTextW(g_pLblAll, L"Общий прогресс: 0%"); SetWindowTextW(g_pLblCur, L"Подготовка...");
    for (HWND b : { g_pBarAll, g_pBarCur }) { SendMessageW(b, PBM_SETSTATE, PBST_NORMAL, 0); SendMessageW(b, PBM_SETPOS, 0, 0); }
    RECT mr, pr; GetWindowRect(g_hwnd, &mr); GetWindowRect(g_pw, &pr);
    SetWindowPos(g_pw, 0, mr.left + ((mr.right - mr.left) - (pr.right - pr.left)) / 2, mr.top + ((mr.bottom - mr.top) - (pr.bottom - pr.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    EnableWindow(g_hwnd, FALSE);
    if (!IsIconic(g_hwnd)) ShowWindow(g_pw, SW_SHOW);
    TBSet(TBPF_NORMAL, 0, K_INFO);
}
static void HideProgress() {
    ShowWindow(g_pw, SW_HIDE); EnableWindow(g_hwnd, TRUE);
    if (!IsIconic(g_hwnd)) SetActiveWindow(g_hwnd);
}

// --- редактирование прямо в таблице
static void Balloon(HWND e, const wchar_t* t) {
    EDITBALLOONTIP b = { sizeof b, L"Impedit", t, TTI_WARNING }; SendMessageW(e, EM_SHOWBALLOONTIP, 0, (LPARAM)&b);
}
static void EndEdit(bool commit, bool lost = false) {
    if (!g_edit) return;
    HWND e = g_edit; int row = g_editRow; ws v = Txt(e);
    while (!v.empty() && v.back() == L' ') v.pop_back();
    if (commit && !okAscii(v)) {
        if (!lost) { Balloon(e, L"Допустимы только латиница, цифры и знаки ASCII."); return; }
        commit = false; Log(K_WARN, L"Значение отклонено: допустимы только символы ASCII."); SetStatus(K_WARN, L"Значение отклонено: допустимы только символы ASCII.");
    }
    g_edit = 0; DestroyWindow(e);
    if (commit && row >= 0 && row < (int)g_groups.size()) { g_groups[row].newv = v; RefreshRow(row); }
    if (!lost) SetFocus(D(ID_LIST));
}
static LRESULT CALLBACK EditProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_GETDLGCODE: return CallWindowProcW(g_editOld, h, m, w, l) | DLGC_WANTALLKEYS;
    case WM_KEYDOWN:
        if (w == VK_RETURN) { EndEdit(true); return 0; }
        if (w == VK_ESCAPE) { EndEdit(false); return 0; }
        break;
    case WM_CHAR:
        if (w == VK_RETURN || w == VK_ESCAPE) return 0;
        if (w > 0x7f) { Balloon(h, L"Допустимы только латиница, цифры и знаки ASCII."); return 0; }
        break;
    case WM_KILLFOCUS: PostMessageW(g_hwnd, WM_EDITLOST, (WPARAM)h, 0); break;
    }
    return CallWindowProcW(g_editOld, h, m, w, l);
}
static void BeginEdit(int row) {
    if (g_mode != 0 || row < 0 || row >= (int)g_groups.size()) return;
    EndEdit(true);
    HWND lv = D(ID_LIST); ListView_EnsureVisible(lv, row, FALSE);
    RECT rc; if (!ListView_GetSubItemRect(lv, row, 2, LVIR_LABEL, &rc)) return;
    g_editRow = row;
    g_edit = CreateWindowExW(0, L"EDIT", g_groups[row].newv.c_str(), WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                             rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, lv, 0, GetModuleHandleW(0), 0);
    SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_font, TRUE); SendMessageW(g_edit, EM_LIMITTEXT, g_groups[row].max, 0);
    g_editOld = (WNDPROC)SetWindowLongPtrW(g_edit, GWLP_WNDPROC, (LONG_PTR)EditProc);
    SetFocus(g_edit); SendMessageW(g_edit, EM_SETSEL, 0, -1);
}

// --- раскладка
static void Layout() {
    EndEdit(false);
    RECT rc; GetClientRect(g_hwnd, &rc); int W = rc.right, H = rc.bottom, M = P(10);
    SendMessageW(g_sb, WM_SIZE, 0, 0); RECT sr; GetWindowRect(g_sb, &sr); int sbH = sr.bottom - sr.top; H -= sbH;
    auto mv = [&](int id, int x, int y, int w, int h) { MoveWindow(D(id), x, y, w, h, TRUE); };
    mv(ID_OPEN, M, M, P(150), P(28)); mv(ID_PATH, M + P(160), M + P(5), W - 2 * M - P(160), P(20));
    int top = M + P(36), logH = P(130), lh = std::max(P(100), H - top - P(34) - P(40) - logH - 2 * M);
    mv(ID_LIST, M, top, W - 2 * M, lh); int y = top + lh + P(6);
    mv(ID_LBLUDF, M, y + P(4), P(150), P(20)); mv(ID_UDF, M + P(155), y, W - 2 * M - P(155) - P(200), P(26)); mv(ID_ALL, W - M - P(190), y, P(190), P(26)); y += P(34);
    mv(ID_SAVE, M, y, P(230), P(30)); mv(ID_HINT, M + P(242), y + P(2), W - 2 * M - P(242), P(30)); y += P(40);
    mv(ID_LOG, M, y, W - 2 * M, std::max(P(60), H - y - M));
}
static HWND Ctl(const wchar_t* cls, const wchar_t* t, DWORD st, int id, DWORD ex = 0) {
    return CreateWindowExW(ex, cls, t, WS_CHILD | WS_VISIBLE | st, 0, 0, 10, 10, g_hwnd, (HMENU)(INT_PTR)id, 0, 0);
}

// --- открытие / запись
static void StartOpen(const ws& path) {
    if (g_mode != 0) { SetStatus(K_WARN, L"Дождитесь окончания текущей операции."); return; }
    DWORD a = GetFileAttributesW(path.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) { Fail(Err((L"Не удалось открыть «" + path + L"»").c_str())); return; }
    if (a & FILE_ATTRIBUTE_DIRECTORY) { Fail(L"«" + path + L"» - это папка, а не файл образа."); return; }
    if (changed() && Dlg(g_hwnd, L"Есть несохранённые изменения", L"Открыть другой образ и отбросить правки?", TD_WARNING_ICON, TDCBF_YES_BUTTON | TDCBF_NO_BUTTON) != IDYES) return;
    EndEdit(false); g_path = path; SetWindowTextW(D(ID_PATH), path.c_str());
    g_groups.clear(); g_ents.clear(); FillList();
    g_mode = 1; UpdateUi(); ShowProgress(L"Чтение образа...");
    HANDLE t = CreateThread(0, 0, ScanThread, 0, 0, 0);
    if (!t) { HideProgress(); Fail(Err(L"Не удалось запустить поток чтения")); return; }
    CloseHandle(t);
}
static void OnOpen() {
    wchar_t f[MAX_PATH] = L""; OPENFILENAMEW o = { sizeof o }; o.hwndOwner = g_hwnd;
    o.lpstrFilter = L"Образы дисков (*.iso;*.udf;*.img)\0*.iso;*.udf;*.img\0Все файлы\0*.*\0";
    o.lpstrFile = f; o.nMaxFile = MAX_PATH; o.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetOpenFileNameW(&o)) StartOpen(f);
}
static void OnSave() {
    EndEdit(true);
    std::vector<int> ch; for (int i = 0; i < (int)g_groups.size(); i++) if (g_groups[i].newv != g_groups[i].value) ch.push_back(i);
    if (ch.empty()) return;
    for (int gi : ch) {
        auto& g = g_groups[gi];
        if (!okAscii(g.newv)) { Fail(g.where + L", " + g.field + L": только латиница, цифры и знаки ASCII."); return; }
        if ((int)g.newv.size() > g.max) { Fail(g.where + L", " + g.field + L": не больше " + std::to_wstring(g.max) + L" символов."); return; }
    }
    if (!g_noAsk) {
        bool v = false;
        if (Dlg(g_hwnd, L"Записать изменения прямо в образ?", Fmt(L"Будет изменено групп: %d. Копия не создаётся, правка идёт в самом файле.", (int)ch.size()),
                TD_WARNING_ICON, TDCBF_YES_BUTTON | TDCBF_NO_BUTTON, &v, L"Больше не спрашивать в этой сессии") != IDYES) return;
        g_noAsk = v;
    }
    Job* J = new Job; J->path = g_path; J->size = g_size; std::map<u64, size_t> idx;
    for (int gi : ch) for (int ei : g_groups[gi].all) {
        const Ent& e = g_ents[ei];
        if (!idx.count(e.s->off)) { idx[e.s->off] = J->plans.size(); J->plans.push_back({ e.s->off, e.s->b, e.s->b, e.s->udf, {} }); }
        J->plans[idx[e.s->off]].ed.push_back({ &e, g_groups[gi].newv });
    }
    for (auto& p : J->plans) if (p.buf.size() < S) { Fail(Fmt(L"Сектор 0x%04X выходит за границы файла.", (unsigned)(p.off / S))); delete J; return; }
    std::sort(J->plans.begin(), J->plans.end(), [](const Plan& x, const Plan& y) { return x.off < y.off; });
    g_job = J; g_mode = 2; UpdateUi(); ShowProgress(L"Запись изменений в образ...");
    HANDLE t = CreateThread(0, 0, SaveThread, 0, 0, 0);
    if (!t) { HideProgress(); delete g_job; g_job = 0; Fail(Err(L"Не удалось запустить поток записи")); return; }
    CloseHandle(t);
}
static void FinishScan() {
    HideProgress(); g_mode = 0; buildEntries(); FillList();
    int warns = 0;
    for (auto& w : g_info.warn) { Log(K_WARN, w); warns++; }
    if (g_groups.empty()) { Fail(L"В файле не найдены дескрипторы ISO9660 или UDF - это не образ диска?"); return; }
    Log(K_OK, Fmt(L"Образ прочитан: ISO9660/Joliet томов: %d, UDF-структур: %d, групп значений: %d.", (int)g_info.iso.size(), (int)g_info.udf.size(), (int)g_groups.size()));
    UpdateUi();
    if (warns) { TBSet(TBPF_PAUSED, 1000, K_WARN); SetStatus(K_WARN, Fmt(L"Образ прочитан, предупреждений: %d - см. журнал.", warns)); }
    else { TBSet(TBPF_NOPROGRESS, 0, K_INFO); }
    if (GetForegroundWindow() != g_hwnd) { FLASHWINFO fi = { sizeof fi, g_hwnd, FLASHW_TRAY | FLASHW_TIMERNOFG, 2, 0 }; FlashWindowEx(&fi); }
}
static void FinishSave() {
    Job* J = g_job; g_job = 0;
    for (auto& p : J->plans) if (Sec* s = findSec(p.off)) s->b = p.buf;
    for (auto& g : g_groups) if (g.newv != g.value) { Log(K_OK, Fmt(L"%s / %s: «%s» -> «%s» (записей: %d)", g.where.c_str(), g.field.c_str(), g.value.c_str(), g.newv.c_str(), (int)g.all.size())); g.value = g.newv; for (int ei : g.all) g_ents[ei].value = g.newv; }
    Log(K_OK, Fmt(L"Записано секторов: %d. Проверка пройдена.", (int)J->plans.size())); delete J;
    HideProgress(); g_mode = 0; FillList(); UpdateUi(); TBSet(TBPF_NOPROGRESS, 0, K_INFO); SetStatus(K_OK, L"Изменения записаны и проверены.");
    if (GetForegroundWindow() != g_hwnd) { FLASHWINFO fi = { sizeof fi, g_hwnd, FLASHW_TRAY | FLASHW_TIMERNOFG, 3, 0 }; FlashWindowEx(&fi); }
}
static void OnProg(Prog* p) {
    int mode = p->mode, cur = p->cur, all = p->all; ws text = p->text; delete p;
    switch (mode) {
    case 0:
        if (!IsWindowVisible(g_pw) && g_mode == 0) break;
        SendMessageW(g_pBarCur, PBM_SETPOS, cur, 0); SendMessageW(g_pBarAll, PBM_SETPOS, all, 0);
        SetWindowTextW(g_pLblCur, text.c_str()); SetWindowTextW(g_pLblAll, Fmt(L"Общий прогресс: %d%%", all / 10).c_str());
        TBVal(all); break;
    case 2: SendMessageW(g_pBarCur, PBM_SETPOS, 1000, 0); SendMessageW(g_pBarAll, PBM_SETPOS, 1000, 0); FinishSave(); break;
    case 3: if (g_job) { delete g_job; g_job = 0; } Fail(text); break;
    case 4: FinishScan(); break;
    }
}
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == g_tbMsg && g_tbMsg) {
        if (!g_tb && SUCCEEDED(CoCreateInstance(CLSID_TaskbarList, 0, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&g_tb)))) { if (FAILED(g_tb->HrInit())) { g_tb->Release(); g_tb = 0; } }
        TBApply(); return 0;
    }
    switch (m) {
    case WM_CREATE: {
        g_hwnd = h;
        NONCLIENTMETRICSW nm = { sizeof nm }; SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof nm, &nm, 0);
        g_font = CreateFontIndirectW(&nm.lfMessageFont); nm.lfMessageFont.lfWeight = FW_SEMIBOLD; g_bold = CreateFontIndirectW(&nm.lfMessageFont);
        Ctl(L"BUTTON", L"Открыть образ...", BS_PUSHBUTTON | WS_TABSTOP, ID_OPEN);
        Ctl(L"STATIC", L"Откройте образ или перетащите файл в окно.", SS_ENDELLIPSIS | SS_PATHELLIPSIS, ID_PATH);
        HWND lv = Ctl(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, ID_LIST, WS_EX_CLIENTEDGE);
        ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
        SetWindowTheme(lv, L"Explorer", 0);
        AddCol(lv, 0, L"Где", 170); AddCol(lv, 1, L"Поле", 190); AddCol(lv, 2, L"Значение (двойной щелчок)", 190); AddCol(lv, 3, L"Исходное", 150); AddCol(lv, 4, L"Записей", 70);
        Ctl(L"STATIC", L"UDF для всех строк:", 0, ID_LBLUDF); Ctl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, ID_UDF, WS_EX_CLIENTEDGE);
        SendMessageW(D(ID_UDF), EM_LIMITTEXT, 23, 0); SendMessageW(D(ID_UDF), EM_SETCUEBANNER, TRUE, (LPARAM)L"*MyTool");
        Ctl(L"BUTTON", L"Подставить во все UDF", BS_PUSHBUTTON | WS_TABSTOP, ID_ALL);
        Ctl(L"BUTTON", L"Записать изменения в образ", BS_PUSHBUTTON | WS_TABSTOP, ID_SAVE);
        Ctl(L"STATIC", L"Запись идёт прямо в открытый файл, без копии. F2 или двойной щелчок по значению - правка.", 0, ID_HINT);
        HWND lg = Ctl(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_NOSORTHEADER | WS_TABSTOP, ID_LOG, WS_EX_CLIENTEDGE);
        ListView_SetExtendedListViewStyle(lg, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
        SetWindowTheme(lg, L"Explorer", 0);
        AddCol(lg, 0, L"Статус", 80); AddCol(lg, 1, L"Время", 70); AddCol(lg, 2, L"Журнал событий, предупреждений и ошибок", 700);
        g_sb = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, h, (HMENU)(INT_PTR)ID_SB, 0, 0);
        EnumChildWindows(h, [](HWND c, LPARAM) -> BOOL { SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE); return TRUE; }, 0);
        CreateProgressWindow();
        SetStatus(K_INFO, L"Готово. Откройте образ ISO/UDF.");
        g_tbMsg = RegisterWindowMessageW(L"TaskbarButtonCreated");
        ChangeWindowMessageFilterEx(h, g_tbMsg, MSGFLT_ALLOW, 0);
        ChangeWindowMessageFilterEx(h, WM_DROPFILES, MSGFLT_ALLOW, 0); ChangeWindowMessageFilterEx(h, 0x49, MSGFLT_ALLOW, 0);
        DragAcceptFiles(h, TRUE); UpdateUi(); return 0; }
    case WM_SIZE:
        Layout();
        if (w == SIZE_RESTORED || w == SIZE_MAXIMIZED) { if (g_mode != 0 && !IsWindowVisible(g_pw)) ShowWindow(g_pw, SW_SHOWNOACTIVATE); }
        return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize = { P(760), P(620) }; return 0;
    case WM_DROPFILES: {
        wchar_t f[MAX_PATH * 2]; ws p;
        if (DragQueryFileW((HDROP)w, 0, f, MAX_PATH * 2)) p = f;
        DragFinish((HDROP)w);
        if (!p.empty()) StartOpen(p);
        return 0; }
    case WM_STARTOPEN: StartOpen(g_startPath); return 0;
    case WM_EDITLOST: if (g_edit == (HWND)w) EndEdit(true, true); return 0;
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case ID_OPEN: OnOpen(); break;
        case ID_SAVE: OnSave(); break;
        case ID_ALL: {
            ws v = Txt(D(ID_UDF)); while (!v.empty() && v.back() == L' ') v.pop_back();
            if (!okAscii(v)) { Balloon(D(ID_UDF), L"Допустимы только латиница, цифры и знаки ASCII."); break; }
            int n = 0;
            for (int i = 0; i < (int)g_groups.size(); i++) if (g_ents[g_groups[i].all[0]].s->udf) { g_groups[i].newv = v; RefreshRow(i); n++; }
            if (!n) { Log(K_WARN, L"В образе нет UDF-строк для подстановки."); SetStatus(K_WARN, L"В образе нет UDF-строк."); TBSet(TBPF_PAUSED, 1000, K_WARN); }
            break; }
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR* nh = (NMHDR*)l;
        if (nh->idFrom == ID_LIST) {
            if (nh->code == NM_DBLCLK) { NMITEMACTIVATE* a = (NMITEMACTIVATE*)l; if (a->iItem >= 0) BeginEdit(a->iItem); }
            else if (nh->code == LVN_KEYDOWN) { NMLVKEYDOWN* k = (NMLVKEYDOWN*)l; if (k->wVKey == VK_F2 || k->wVKey == VK_RETURN) BeginEdit(ListView_GetNextItem(D(ID_LIST), -1, LVNI_SELECTED)); }
            else if (nh->code == LVN_BEGINSCROLL) EndEdit(true);
        }
        if (nh->code == NM_CUSTOMDRAW && (nh->idFrom == ID_LIST || nh->idFrom == ID_LOG)) {
            LPNMLVCUSTOMDRAW cd = (LPNMLVCUSTOMDRAW)l;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                size_t i = (size_t)cd->nmcd.dwItemSpec;
                if (nh->idFrom == ID_LIST && i < g_groups.size() && g_groups[i].newv != g_groups[i].value) { cd->clrText = RGB(0, 90, 190); SelectObject(cd->nmcd.hdc, g_bold); return CDRF_NEWFONT; }
                if (nh->idFrom == ID_LOG && i < g_logTypes.size()) {
                    int t = g_logTypes[i];
                    if (t == K_ERR) { cd->clrText = RGB(200, 30, 30); return CDRF_NEWFONT; }
                    if (t == K_WARN) { cd->clrText = RGB(176, 96, 0); return CDRF_NEWFONT; }
                    if (t == K_OK) { cd->clrText = RGB(16, 124, 16); return CDRF_NEWFONT; }
                }
            }
            return CDRF_DODEFAULT;
        }
        return 0; }
    case WM_APP + 1: OnProg((Prog*)l); return 0;
    case WM_CLOSE:
        if (g_mode != 0) { Dlg(h, L"Идёт операция", L"Дождитесь завершения чтения или записи образа.", TD_INFORMATION_ICON, TDCBF_OK_BUTTON); return 0; }
        if (changed() && Dlg(h, L"Есть несохранённые изменения", L"Закрыть Impedit без записи в образ?", TD_WARNING_ICON, TDCBF_YES_BUTTON | TDCBF_NO_BUTTON) != IDYES) return 0;
        DestroyWindow(h); return 0;
    case WM_DESTROY: if (g_tb) g_tb->Release(); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int show) {
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    HDC dc = GetDC(0); g_dpi = GetDeviceCaps(dc, LOGPIXELSX); ReleaseDC(0, dc);
    INITCOMMONCONTROLSEX ic = { sizeof ic, ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES }; InitCommonControlsEx(&ic);
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) { if (argc > 1) g_startPath = argv[1]; LocalFree(argv); }
    WNDCLASSW wc = {}; wc.lpfnWndProc = WndProc; wc.hInstance = hi; wc.hCursor = LoadCursor(0, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.lpszClassName = L"Impedit"; wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1));
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"Impedit", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, P(900), P(740), 0, 0, hi, 0);
    ShowWindow(h, show); UpdateWindow(h);
    if (!g_startPath.empty()) PostMessageW(h, WM_STARTOPEN, 0, 0);
    MSG m; while (GetMessageW(&m, 0, 0, 0) > 0) { if (!IsDialogMessageW(h, &m)) { TranslateMessage(&m); DispatchMessageW(&m); } }
    CoUninitialize(); return (int)m.wParam;
}
