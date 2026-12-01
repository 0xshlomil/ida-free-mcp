#ifndef IDA_MCP_TESTING
#include "../ida_pre.h"
#endif

#include "registry.h"
#include "../utils.h"

#ifndef IDA_MCP_TESTING
#include <funcs.hpp>
#include <hexrays.hpp>
#include <kernwin.hpp>
#include <lines.hpp>
#include <loader.hpp>
#include <moves.hpp>
#include <name.hpp>
#endif

#include <chrono>
#include <string>
#include <thread>
#include <vector>

using namespace mcp;

#ifndef IDA_MCP_TESTING

// ═══════════════════════════════════════════════════════════════════
// Debug/verbose mode
// ═══════════════════════════════════════════════════════════════════

static bool g_debug = false;

static void dbg(const char* fmt, ...) {
    if (!g_debug) return;
    va_list va;
    va_start(va, fmt);
    vmsg(fmt, va);
    va_end(va);
}

// ═══════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════

static std::string ptr_hex(uintptr_t p) {
    char buf[32];
    qsnprintf(buf, sizeof(buf), "0x%lx", p);
    return buf;
}

// ═══════════════════════════════════════════════════════════════════
// Tool: debug_mode - toggle verbose logging to IDA console
// ═══════════════════════════════════════════════════════════════════

static json tool_debug_mode(const json& params) {
    bool enable = params.value("enable", !g_debug);  // toggle if not specified
    g_debug = enable;
    msg("[MCP] Debug mode: %s\n", g_debug ? "ON" : "OFF");
    return {{"debug", g_debug}};
}

// ═══════════════════════════════════════════════════════════════════
// Tool: hexrays_diag - SDK status check
// ═══════════════════════════════════════════════════════════════════

static json tool_hexrays_diag(const json&) {
    json result;

    dbg("[MCP] hexrays_diag: checking SDK status\n");

    result["init_hexrays_plugin"] = (bool)init_hexrays_plugin();

    hexdsp_t* dsp = get_hexdsp();
    if (dsp)
        result["hexdsp"] = ptr_hex((uintptr_t)dsp);
    else
        result["hexdsp"] = nullptr;

    // Plugin list - find hexcx
    result["hexcx_loaded"] = false;
    json all_plugins = json::array();
    for (const plugin_info_t* pi = get_plugins(); pi != nullptr; pi = pi->next) {
        const char* pi_path = pi->path;
        if (pi_path == nullptr) continue;
        json pj = {
            {"path", std::string(pi_path)},
        };
        if (pi->entry)
            pj["entry_addr"] = ptr_hex((uintptr_t)pi->entry);
        // Check for hexcx/hexx
        if (strstr(pi_path, "hexcx") || strstr(pi_path, "hexx")) {
            result["hexcx_loaded"] = true;
            result["hexcx_path"] = std::string(pi_path);
            if (pi->entry)
                result["hexcx_entry"] = ptr_hex((uintptr_t)pi->entry);
            pj["is_hexrays"] = true;
        }
        all_plugins.push_back(pj);
    }
    result["plugins"] = all_plugins;

    // Add guidance for LLMs interpreting this output
    if (!result.value("init_hexrays_plugin", false)) {
        result["note"] = "Hex-Rays SDK is not initialized. This is normal for IDA Free. "
                         "The 'decompile' tool uses GUI-based decompilation and works without the SDK.";
    }

    dbg("[MCP] hexrays_diag: done\n");
    return result;
}

// ═══════════════════════════════════════════════════════════════════
// Tool: decompile - GUI-based decompilation
// ═══════════════════════════════════════════════════════════════════

// Try to read pseudocode via vdui_t probing (Method A).
// get_viewer_user_data() may return the vdui_t* directly.
// We validate by checking that vdui_t::ct matches the widget pointer.
// If valid, we read cfunc_t::sv (strvec_t) which contains the pseudocode
// lines. These are core SDK types - no hexdsp calls needed for reading.
static bool read_pseudocode_via_vdui(TWidget *w, ea_t func_ea,
                                     std::string& out_text, int& out_lines) {
    void *ud = get_viewer_user_data(w);
    if (!ud) return false;

    vdui_t *vu = (vdui_t*)ud;

    // Validate: ct must match widget, flags must be sane
    if (vu->ct != w) return false;
    if ((vu->flags & ~(VDUI_VISIBLE | VDUI_VALID)) != 0) return false;
    if (vu->view_idx < 0 || vu->view_idx >= 26) return false;
    if (!vu->visible() || !vu->valid()) return false;

    // Get cfunc_t* via qrefcnt_t<cfunc_t>::operator T*()
    cfunc_t *cf = vu->cfunc;
    if (!cf) return false;

    // Verify this is the right function and text is ready
    if (cf->entry_ea != func_ea) return false;
    if (!(cf->statebits & CFS_TEXT)) return false;

    // Read strvec_t (qvector<simpleline_t>) - all core SDK types
    const strvec_t &sv = cf->sv;
    std::string text;
    for (size_t i = 0; i < sv.size(); i++) {
        qstring clean;
        tag_remove(&clean, sv[i].line);
        if (i > 0) text += "\n";
        text += clean.c_str();
    }

    out_text = std::move(text);
    out_lines = (int)sv.size();
    dbg("[MCP] decompile: read %d lines via vdui_t probe\n", out_lines);
    return true;
}

// Try to read pseudocode via place_t iteration (Method B).
// Uses the custom viewer's place_t virtual methods (generate/next)
// which are implemented by hexcx64.so internally and don't need hexdsp.
static bool read_pseudocode_via_places(TWidget *w,
                                       std::string& out_text, int& out_lines) {
    lochist_entry_t loc;
    if (!get_custom_viewer_location(&loc, w, false)) return false;
    if (!loc.place()) return false;

    void *viewer_ud = get_viewer_user_data(w);
    place_t *cur = loc.place()->clone();
    if (!cur) return false;

    // Go to the very beginning by calling prev() repeatedly
    int rewind_count = 0;
    while (cur->prev(viewer_ud) && rewind_count < 100000)
        rewind_count++;

    std::string text;
    int line_count = 0;
    const int MAX_LINES = 50000;

    while (line_count < MAX_LINES) {
        qstrvec_t lines;
        int deflnnum;
        color_t pfx_color;
        bgcolor_t bgcolor;
        int n = cur->generate(&lines, &deflnnum, &pfx_color, &bgcolor,
                              viewer_ud, 5000);

        if (n <= 0) break;

        for (size_t i = 0; i < (size_t)n && i < lines.size(); i++) {
            qstring clean;
            tag_remove(&clean, lines[i]);
            if (line_count > 0) text += "\n";
            text += clean.c_str();
            line_count++;
        }

        if (!cur->next(viewer_ud)) break;
    }

    delete cur;

    if (line_count == 0) return false;

    out_text = std::move(text);
    out_lines = line_count;
    dbg("[MCP] decompile: read %d lines via place iteration (rewound %d)\n",
        out_lines, rewind_count);
    return true;
}

// Number of milliseconds to keep polling for pseudocode after F5. The IDA Free
// cloud decompiler is asynchronous and can take several seconds.
static const int DECOMPILE_POLL_BUDGET_MS = 45000;
static const int DECOMPILE_POLL_INTERVAL_MS = 100;

// Phase 1 (main thread): validate, navigate, close stale tabs, trigger F5.
// Returns either a final error result (has "ok") or a context object with
// "start_ea" and "candidates" for the polling phase.
static json decompile_prepare(const std::string& addr_str) {
    ea_t ea = utils::parse_address(addr_str);
    func_t* pfn = get_func(ea);
    if (!pfn) {
        return {
            {"addr", addr_str}, {"ok", false},
            {"error", "No function at " + utils::hex_str(ea)},
        };
    }

    dbg("[MCP] decompile: function %s-%s\n",
        utils::hex_str(pfn->start_ea).c_str(),
        utils::hex_str(pfn->end_ea).c_str());

    // Activate the disassembly view BEFORE F5. hx:GenPseudo decompiles the
    // current address of the *focused* widget — if a Pseudocode widget is the
    // active one (e.g. left over from a previous call), F5 just re-runs on ITS
    // function and never refreshes to ours, which is the stale-output bug.
    if (TWidget *dv = find_widget("IDA View-A"))
        activate_widget(dv, true);

    // Navigate only after the disassembly view has focus. A jump made
    // while a pseudocode tab is active does not update IDA View-A.
    if (!jumpto(pfn->start_ea))
        throw std::runtime_error("Cannot navigate to the requested function");

    // Close leftover Pseudocode widgets BEFORE triggering F5. With the
    // asynchronous cloud decompiler (IDA Free / hexcx) the new output may
    // not have landed in the widget yet when we first poll, and a stale
    // widget still showing the *previous* function could be picked up —
    // worse, if the previous function calls ours, its text contains our
    // name at the call site. Once all pseudocode tabs are closed, any
    // Pseudocode-* widget found afterwards holds freshly generated output.
    // Trade-off: pseudocode tabs the user had open are closed too.
    for (char c = 'A'; c <= 'Z'; c++) {
        char buf[32];
        qsnprintf(buf, sizeof(buf), "Pseudocode-%c", c);
        if (TWidget *w = find_widget(buf))
            close_widget(w, 0);
    }

    // Trigger F5 decompilation via GUI action
    bool acted = process_ui_action("hx:GenPseudo");
    dbg("[MCP] decompile: hx:GenPseudo = %d\n", acted);

    if (!acted) {
        return {
            {"addr", utils::hex_str(pfn->start_ea)}, {"ok", false},
            {"error", "Decompiler action failed (hx:GenPseudo)"},
        };
    }

    // On IDA Pro, Method A (vdui_t/cfunc probe) validates by cfunc_t::entry_ea.
    // IDA Free's cloud decompiler (hexcx) does NOT populate cfunc_t/vdui_t, so
    // there we must read the widget text (Method B) and validate that it belongs
    // to our function. Validate the *declaration line only* (issue #6): checking
    // for the name anywhere in the text also matches a stale widget of a caller,
    // because the call site contains the callee's name. The pseudocode may show
    // the raw name or a demangled name, so match against both.
    qstring fname;
    get_func_name(&fname, pfn->start_ea);

    json candidates = json::array();
    if (!fname.empty()) candidates.push_back(fname.c_str());

    // Demangled short form, with any argument list stripped
    // ("Foo::bar(int)" -> "Foo::bar"), so mangled functions match too.
    qstring dname;
    get_short_name(&dname, pfn->start_ea);
    std::string demangled = utils::trim(dname.c_str());
    {
        size_t paren = demangled.find('(');
        if (paren != std::string::npos && paren > 0)
            demangled = utils::trim(demangled.substr(0, paren));
    }
    if (!demangled.empty() &&
        (candidates.empty() || candidates[0].get<std::string>() != demangled))
        candidates.push_back(demangled);

    return {
        {"start_ea", (uint64_t)pfn->start_ea},
        {"candidates", candidates},
    };
}

// Phase 2 (main thread, one attempt): look for a Pseudocode-* widget showing
// the requested function and read it. Returns the success result, or null if
// the pseudocode is not available yet.
static json decompile_try_read(ea_t start_ea,
                               const std::vector<std::string>& candidates) {
    for (char c = 'A'; c <= 'Z'; c++) {
        char buf[32];
        qsnprintf(buf, sizeof(buf), "Pseudocode-%c", c);
        TWidget *w = find_widget(buf);
        if (!w) continue;

        // Method A: cfunc probe (IDA Pro — self-validates entry_ea).
        std::string pseudocode;
        int line_count = 0;
        if (read_pseudocode_via_vdui(w, start_ea, pseudocode, line_count)) {
            return {
                {"addr", utils::hex_str(start_ea)},
                {"pseudocode", pseudocode}, {"lines", line_count}, {"ok", true},
            };
        }

        // Method B: text iteration (IDA Free). Accept only if the
        // declaration line of the text declares this function, so a
        // stale widget (e.g. showing a caller of this function) is
        // skipped and the poll loop waits for fresh output.
        std::string t;
        int tl = 0;
        if (read_pseudocode_via_places(w, t, tl)) {
            std::string decl = utils::pseudocode_decl_line(t);
            for (const std::string& cand : candidates) {
                if (utils::line_declares_function(decl, cand)) {
                    return {
                        {"addr", utils::hex_str(start_ea)},
                        {"pseudocode", t}, {"lines", tl}, {"ok", true},
                    };
                }
            }
        }
    }
    return nullptr;
}

// Runs on the HTTP worker thread, NOT the IDA main thread (issue #10).
// IDA Free's cloud decompiler delivers its result asynchronously through the
// main thread's event loop. Polling (and sleeping) inside a single main-thread
// request starves that loop, so the pseudocode widget is never populated.
// Instead each IDA interaction is a short main-thread request, and the waiting
// between attempts happens here, leaving the main thread free.
static json tool_decompile(const json& params) {
    std::string addr_str = params.value("addr", "");

    try {
        json ctx = idasync::execute_on_main_thread(
            [&addr_str]() -> json {
                try {
                    return decompile_prepare(addr_str);
                } catch (const std::exception& e) {
                    return {
                        {"addr", addr_str}, {"ok", false},
                        {"error", std::string("Exception: ") + e.what()},
                    };
                }
            });
        if (ctx.contains("ok")) return ctx;

        const ea_t start_ea = (ea_t)ctx["start_ea"].get<uint64_t>();
        const std::vector<std::string> candidates =
            ctx["candidates"].get<std::vector<std::string>>();

        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(DECOMPILE_POLL_BUDGET_MS);
        int attempts = 0;
        while (true) {
            attempts++;
            json r = idasync::execute_on_main_thread(
                [start_ea, &candidates]() -> json {
                    return decompile_try_read(start_ea, candidates);
                });
            if (!r.is_null()) {
                dbg("[MCP] decompile: pseudocode ready after %d attempts\n", attempts);
                return r;
            }
            if (std::chrono::steady_clock::now() >= deadline) break;
            std::this_thread::sleep_for(
                std::chrono::milliseconds(DECOMPILE_POLL_INTERVAL_MS));
        }

        return {
            {"addr", utils::hex_str(start_ea)}, {"ok", false},
            {"error", "No pseudocode widget for this function after decompilation"},
        };

    } catch (const std::exception& e) {
        return {
            {"addr", addr_str}, {"ok", false},
            {"error", std::string("Exception: ") + e.what()},
        };
    }
}

#endif // !IDA_MCP_TESTING

void register_decompiler_tools(McpProtocol& mcp) {
#ifndef IDA_MCP_TESTING
    mcp.register_tool(
        {"debug_mode",
         "Toggle debug/verbose logging to IDA console",
         SchemaBuilder()
             .bool_prop("enable", "Enable (true) or disable (false) debug logging")
             .build()},
        ida_sync_tool(tool_debug_mode)
    );

    mcp.register_tool(
        {"hexrays_diag",
         "Check Hex-Rays decompiler SDK status (init_hexrays_plugin, hexdsp, loaded plugins). "
         "NOTE: On IDA Free these will report 'not initialized' — this is expected and does NOT "
         "affect the 'decompile' tool, which uses GUI-based decompilation instead of the SDK API.",
         SchemaBuilder().build()},
        ida_sync_tool(tool_hexrays_diag)
    );

    mcp.register_tool(
        {"decompile",
         "Decompile a function to pseudocode. Works on both IDA Pro and IDA Free — uses GUI-based "
         "decompilation (F5) and reads output from the pseudocode widget, no Hex-Rays SDK required.",
         SchemaBuilder()
             .string_prop("addr", "Function address (hex or decimal)")
             .build()},
        // Not wrapped in ida_sync_tool: the handler schedules its own
        // main-thread work so it can wait without blocking IDA (issue #10).
        tool_decompile
    );
#endif
}
