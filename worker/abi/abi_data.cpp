#include "abi_common.hpp"

#include <segment.hpp>
#include <ua.hpp>
#include <lines.hpp>

using namespace ih_abi;

namespace {

const char *strtype_name(int type)
{
    if (is_synth_strtype(type)) return synth_provider_label(get_synth_provider_id(type)).c_str();
    switch (get_str_type_code(type)) {
        case STRTYPE_C:      return "c";
        case STRTYPE_C_16:   return "utf16";
        case STRTYPE_C_32:   return "utf32";
        case STRTYPE_PASCAL: return "pascal";
        case STRTYPE_LEN2:   return "len2";
        case STRTYPE_LEN4:   return "len4";
        default:             return "other";
    }
}

void write_synth_entry(ih_jw_t *w, const synth_string_t &s)
{
    ih_jw_obj_begin(w);
    ih_jw_kv_ea(w, "ea", (uint64_t)s.ea);
    ih_jw_kv_str(w, "text", s.text.c_str());
    ih_jw_kv_str(w, "provider", synth_provider_label(s.provider).c_str());
    ih_jw_kv_u64(w, "flags", (uint64_t)s.flags);
    ih_jw_key(w, "uses");
    ih_jw_arr_begin(w);
    for (ea_t a : s.uses) ih_jw_ea(w, (uint64_t)a);
    ih_jw_arr_end(w);
    ih_jw_key(w, "parts");
    ih_jw_arr_begin(w);
    for (ea_t a : s.parts) ih_jw_ea(w, (uint64_t)a);
    ih_jw_arr_end(w);
    ih_jw_obj_end(w);
}

} // namespace

extern "C" {

int ih_abi_strings(
    const char *filter, ih_regex_match_fn rx_fn, void *rx_ctx,
    size_t min_len, size_t offset, size_t limit,
    const char *source, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *src = (source && *source) ? source : "all";
        bool src_all = strcmp(src, "all") == 0;
        bool src_raw = strcmp(src, "raw") == 0;
        bool src_dec = strcmp(src, "decompiler") == 0;
        bool src_syn = strcmp(src, "synthetic") == 0;
        if (!src_all && !src_raw && !src_dec && !src_syn)
            return fail_cstr(err, "source must be one of: all, raw, decompiler, synthetic");

        ensure_strlist();
        size_t total = get_strlist_qty();
        size_t matched = 0, returned = 0;

        ih_jw_obj_begin(w);
        ih_jw_key(w, "strings");
        ih_jw_arr_begin(w);
        for (size_t i = 0; i < total; i++) {
            string_info_ex_t si;
            if (!get_strlist_item_ex(&si, i)) continue;
            bool is_syn = is_synth_entry(si);
            uchar pid = is_syn ? get_synth_provider_id(si.type) : SYNTHSTR_PROVIDER_NONE;
            bool is_dec = is_syn && pid == SYNTHSTR_PROVIDER_DECOMPILER;
            if (src_raw && is_syn) continue;
            if (src_syn && !is_syn) continue;
            if (src_dec && !is_dec) continue;
            if ((size_t)si.length < min_len) continue;

            qstring text = strlist_text(si);
            if (filter && *filter && !icontains(text.c_str(), filter)) continue;
            if (rx_fn && !rx_fn(rx_ctx, text.c_str(), text.length())) continue;

            size_t idx = matched++;
            if (idx < offset || returned >= limit) continue;

            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", (uint64_t)si.ea);
            ih_jw_kv_u64(w, "length", (uint64_t)si.length);
            std::string tname = is_synth_strtype(si.type) ? synth_provider_label(pid) : std::string(strtype_name(si.type));
            ih_jw_kv_str(w, "type", tname.c_str());
            ih_jw_kv_str(w, "text", text.c_str());
            ih_jw_kv_bool(w, "synthetic", is_syn);
            ih_jw_kv_bool(w, "from_decompiler", is_dec);
            if (is_syn) ih_jw_kv_str(w, "provider", synth_provider_label(pid).c_str());
            ih_jw_obj_end(w);
            returned++;
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "total", (uint64_t)total);
        ih_jw_kv_u64(w, "matched", (uint64_t)matched);
        ih_jw_kv_u64(w, "returned", (uint64_t)returned);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_strings_synthetic(
    int has_ea, uint64_t ea, int has_range,
    uint64_t start, uint64_t end,
    const char *provider, int related, size_t limit,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        auto matches_prov = [provider](uchar pid) -> bool {
            if (!provider || !*provider) return true;
            return synth_provider_label(pid) == provider;
        };

        ih_jw_obj_begin(w);
        size_t count = 0;
        if (has_ea) {
            ih_jw_kv_str(w, "mode", related ? "related" : "ea");
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_key(w, "strings");
            ih_jw_arr_begin(w);
            synth_strings_t ss;
            if (related) synth_string_get_related(&ss, (ea_t)ea, SYNTHREL_ALL);
            else         synth_string_get(&ss, (ea_t)ea);
            for (const synth_string_t &s : ss) {
                if (count >= limit) break;
                if (!matches_prov(s.provider)) continue;
                write_synth_entry(w, s);
                count++;
            }
            ih_jw_arr_end(w);
            ih_jw_kv_u64(w, "count", (uint64_t)count);
            ih_jw_obj_end(w);
            return 0;
        }
        if (has_range) {
            ea_t s_ea = (start == UINT64_MAX) ? inf_get_min_ea() : (ea_t)start;
            ea_t e_ea = (end == UINT64_MAX) ? inf_get_max_ea() : (ea_t)end;
            ih_jw_kv_str(w, "mode", "range");
            ih_jw_kv_ea(w, "start", (uint64_t)s_ea);
            ih_jw_kv_ea(w, "end", (uint64_t)e_ea);
            ih_jw_key(w, "strings");
            ih_jw_arr_begin(w);
            synth_strings_t ss;
            synth_string_get_range(&ss, s_ea, e_ea);
            for (const synth_string_t &s : ss) {
                if (count >= limit) break;
                if (!matches_prov(s.provider)) continue;
                write_synth_entry(w, s);
                count++;
            }
            ih_jw_arr_end(w);
            ih_jw_kv_u64(w, "count", (uint64_t)count);
            ih_jw_obj_end(w);
            return 0;
        }
        ensure_strlist();
        ih_jw_kv_str(w, "mode", "all");
        ih_jw_key(w, "strings");
        ih_jw_arr_begin(w);
        size_t total = get_strlist_qty();
        for (size_t i = 0; i < total && count < limit; i++) {
            string_info_ex_t si;
            if (!get_strlist_item_ex(&si, i) || !is_synth_entry(si)) continue;
            uchar pid = get_synth_provider_id(si.type);
            if (!matches_prov(pid)) continue;
            synth_strings_t ss;
            bool emitted = false;
            if (synth_string_get(&ss, si.ea)) {
                for (const synth_string_t &s : ss) {
                    if (s.provider == pid && s.text == si.synthetic_string) {
                        write_synth_entry(w, s);
                        emitted = true;
                        count++;
                        break;
                    }
                }
            }
            if (!emitted) {
                ih_jw_obj_begin(w);
                ih_jw_kv_ea(w, "ea", (uint64_t)si.ea);
                ih_jw_kv_str(w, "text", si.synthetic_string.c_str());
                ih_jw_kv_str(w, "provider", synth_provider_label(pid).c_str());
                ih_jw_kv_u64(w, "flags", 0);
                ih_jw_key(w, "uses"); ih_jw_arr_begin(w); ih_jw_arr_end(w);
                ih_jw_key(w, "parts"); ih_jw_arr_begin(w); ih_jw_arr_end(w);
                ih_jw_obj_end(w);
                count++;
            }
        }
        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)count);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_synth_string_set(
    uint64_t ea, const char *text, uint8_t provider_id,
    uint32_t flags, const uint64_t *uses, size_t nuses,
    const uint64_t *parts, size_t nparts,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        synth_string_register_provider(provider_id, "ida-hive");
        synth_strings_t ss;
        synth_string_t item;
        item.ea = (ea_t)ea;
        item.text = text ? text : "";
        item.flags = flags;
        item.provider = provider_id;
        for (size_t i = 0; i < nuses; i++) item.uses.push_back((ea_t)uses[i]);
        for (size_t i = 0; i < nparts; i++) item.parts.push_back((ea_t)parts[i]);
        ss.push_back(std::move(item));

        bool ok = synth_string_set_strings(provider_id, (ea_t)ea, ss);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_u64(w, "provider_id", (uint64_t)provider_id);
        ih_jw_kv_str(w, "provider", synth_provider_label(provider_id).c_str());
        ih_jw_kv_bool(w, "success", ok);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_strings_rebuild(ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        clear_strlist();
        build_strlist();
        ih_jw_obj_begin(w);
        ih_jw_kv_u64(w, "count", (uint64_t)get_strlist_qty());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_find_bytes(
    const uint8_t *pat, const uint8_t *mask, size_t pat_len,
    int has_start, uint64_t start_in, int has_end, uint64_t end_in,
    size_t limit, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        ea_t start = has_start ? (ea_t)start_in : inf_get_min_ea();
        ea_t end = has_end ? (ea_t)end_in : inf_get_max_ea();
        if (end <= start) end = inf_get_max_ea();

        const size_t CHUNK = 65536;
        std::vector<uint8_t> buf(CHUNK + pat_len);
        size_t found = 0;

        ih_jw_obj_begin(w);
        ih_jw_key(w, "matches");
        ih_jw_arr_begin(w);

        // SIMD-accelerated masked scan across loaded segments (handles nibble wildcards too).
        int sqty = get_segm_qty();
        for (int si = 0; si < sqty && found < limit; si++) {
            segment_info_t seg;
            if (!get_segment_info_by_num(&seg, si, 0)) continue;
            ea_t s0 = seg.start_ea > start ? seg.start_ea : start;
            ea_t s1 = seg.end_ea < end ? seg.end_ea : end;
            if (s1 <= s0 || (size_t)(s1 - s0) < pat_len) continue;

            for (ea_t cur = s0; cur < s1 && found < limit; ) {
                size_t want = (size_t)(s1 - cur);
                bool has_overlap_tail = false;
                if (want > CHUNK + pat_len - 1) {
                    want = CHUNK + pat_len - 1;
                    has_overlap_tail = true;
                }
                size_t got = read_available(buf.data(), want, cur);
                bool short_read = (got < want);
                if (got >= pat_len) {
                    bool dedup_tail = (!short_read && has_overlap_tail);
                    size_t pos = 0;
                    while (pos + pat_len <= got && found < limit) {
                        if (dedup_tail && pos >= CHUNK) break;
                        ptrdiff_t hit = ih_asm_scan_masked(buf.data() + pos, got - pos, pat, mask, pat_len);
                        if (hit < 0) break;
                        size_t match_off = pos + (size_t)hit;
                        if (dedup_tail && match_off >= CHUNK) break;
                        ea_t match_ea = cur + (ea_t)match_off;
                        if (match_ea < s1) {
                            ih_jw_obj_begin(w);
                            ih_jw_kv_ea(w, "ea", (uint64_t)match_ea);
                            ih_jw_obj_end(w);
                            found++;
                        }
                        pos = match_off + 1;
                    }
                }
                if (!short_read) {
                    if (!has_overlap_tail) break;
                    cur += CHUNK;
                    continue;
                }
                // Short read ended at an uninitialized hole (or end of segment): advance past the hole.
                ea_t next_ea = cur + (got > 0 ? (ea_t)got : (ea_t)1);
                if (next_ea >= s1) break;
                if (!is_loaded(get_flags(next_ea))) {
                    ea_t nxt = next_that(next_ea, s1, [](flags64_t f, void *) -> bool { return is_loaded(f); }, nullptr);
                    if (nxt == BADADDR || nxt <= next_ea) break;
                    next_ea = nxt;
                }
                cur = next_ea;
            }
        }

        ih_jw_arr_end(w);
        ih_jw_kv_u64(w, "count", (uint64_t)found);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_bytes(uint64_t ea, size_t size, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        std::vector<uint8_t> buf(size);
        size_t got = size > 0 ? read_available(buf.data(), size, (ea_t)ea) : 0;
        std::string hex(got * 2, '\0');
        if (got > 0) ih_asm_hex_encode(buf.data(), got, hex.data());

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_strn(w, "hex", hex.data(), hex.size());
        ih_jw_kv_u64(w, "size", (uint64_t)got);
        if (got < size) {
            ih_jw_kv_u64(w, "requested", (uint64_t)size);
            ih_jw_kv_bool(w, "truncated", 1);
            ih_jw_kv_str(w, "reason", got == 0 ? "no stored bytes at this address"
                                               : "range reaches bytes with no stored value");
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_patch_bytes(uint64_t ea, const uint8_t *bytes, size_t len, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (len > 0) patch_bytes((ea_t)ea, bytes, len);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_u64(w, "patched", (uint64_t)len);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_string(uint64_t ea, const char *encoding, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        const char *enc = (encoding && *encoding) ? encoding : "auto";
        int32 strtype = STRTYPE_C;
        const char *enc_out = "utf8";

        if (strcmp(enc, "utf16") == 0) {
            strtype = STRTYPE_C_16;
            enc_out = "utf16";
        } else if (strcmp(enc, "utf32") == 0) {
            strtype = STRTYPE_C_32;
            enc_out = "utf32";
        } else if (strcmp(enc, "utf8") == 0) {
            strtype = STRTYPE_C;
            enc_out = "utf8";
        } else if (strcmp(enc, "auto") == 0) {
            opinfo_t oi;
            if (get_opinfo(&oi, (ea_t)ea, 0, get_flags((ea_t)ea)) && oi.strtype >= 0) {
                int code = get_str_type_code(oi.strtype);
                if (code == STRTYPE_C_16) { strtype = STRTYPE_C_16; enc_out = "utf16"; }
                else if (code == STRTYPE_C_32) { strtype = STRTYPE_C_32; enc_out = "utf32"; }
            } else {
                // Heuristic for raw UTF-16LE ASCII strings (e.g., Windows literals)
                uint8_t probe[6] = {0};
                if (read_available(probe, 6, (ea_t)ea) >= 6 &&
                    probe[0] >= 0x20 && probe[0] < 0x7F && probe[1] == 0 &&
                    probe[2] >= 0x20 && probe[2] < 0x7F && probe[3] == 0 &&
                    probe[4] >= 0x20 && probe[4] < 0x7F && probe[5] == 0) {
                    strtype = STRTYPE_C_16;
                    enc_out = "utf16";
                }
            }
        } else {
            return fail_cstr(err, "encoding must be auto, utf8, utf16, or utf32");
        }

        size_t len = get_max_strlit_length((ea_t)ea, strtype);
        if (len == 0)
            return fail_cstr(err, "No string at given address");

        qstring out;
        ssize_t res = get_strlit_contents(&out, (ea_t)ea, len, strtype, nullptr, STRCONV_ESCAPE);
        if (res < 0) {
            out.clear();
            get_strlit_contents(&out, (ea_t)ea, len, strtype);
        }
        // Raw unescaped content preferred
        qstring raw;
        get_strlit_contents(&raw, (ea_t)ea, len, strtype);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_strn(w, "string", raw.c_str(), raw.length());
        ih_jw_kv_u64(w, "length", (uint64_t)len);
        ih_jw_kv_str(w, "encoding", enc_out);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_int(uint64_t ea, int size, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uint64_t val = 0;
        switch (size) {
            case 1: val = get_byte((ea_t)ea); break;
            case 2: val = get_word((ea_t)ea); break;
            case 4: val = get_dword((ea_t)ea); break;
            case 8: val = get_qword((ea_t)ea); break;
            default: return fail_cstr(err, "size must be 1, 2, 4, or 8");
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_u64(w, "value", val);
        ih_jw_kv_ea(w, "hex", val);
        ih_jw_kv_i64(w, "size", size);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_put_int(uint64_t ea, uint64_t value, int size, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        uint64_t stored = 0;
        switch (size) {
            case 1: stored = (uint8_t)value;  patch_byte((ea_t)ea, (uint8_t)stored); break;
            case 2: stored = (uint16_t)value; patch_word((ea_t)ea, (uint16_t)stored); break;
            case 4: stored = (uint32_t)value; patch_dword((ea_t)ea, (uint32_t)stored); break;
            case 8: stored = value;           patch_qword((ea_t)ea, stored); break;
            default: return fail_cstr(err, "size must be 1, 2, 4, or 8");
        }
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_u64(w, "value", stored);
        ih_jw_kv_i64(w, "size", size);
        ih_jw_kv_bool(w, "success", 1);
        if (stored != value) {
            ih_jw_kv_u64(w, "requested", value);
            ih_jw_kv_bool(w, "truncated", 1);
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_global_value(uint64_t ea, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        tinfo_t tif;
        asize_t vsize = 0;
        qstring type_str;
        if (get_tinfo(&tif, (ea_t)ea)) {
            vsize = tif.get_size();
            tif.print(&type_str);
        }
        if (vsize == 0 || vsize == BADSIZE) {
            asize_t isz = get_item_size((ea_t)ea);
            vsize = (isz != 0) ? isz : 8;
        }
        if (vsize > 64) vsize = 64;

        std::vector<uint8_t> buf((size_t)vsize);
        size_t got = read_available(buf.data(), (size_t)vsize, (ea_t)ea);
        std::string hex(got * 2, '\0');
        if (got > 0) ih_asm_hex_encode(buf.data(), got, hex.data());

        bool is_be = inf_is_be();
        qstring nm;
        get_name(&nm, (ea_t)ea);

        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_str(w, "name", nm.c_str());
        ih_jw_kv_str_or_null(w, "type", type_str.c_str());
        ih_jw_kv_u64(w, "size", (uint64_t)got);
        ih_jw_kv_bool(w, "big_endian", is_be);
        ih_jw_kv_strn(w, "hex", hex.data(), hex.size());
        bool full = (got == (size_t)vsize && got > 0);
        if (!full) {
            ih_jw_kv_bool(w, "has_value", 0);
            ih_jw_kv_null(w, "value");
            if (got < (size_t)vsize) ih_jw_kv_bool(w, "truncated", 1);
        } else if (got == 1 || got == 2 || got == 4 || got == 8) {
            uint64_t uval = 0;
            if (is_be) {
                for (size_t i = 0; i < got; i++) uval = (uval << 8) | buf[i];
            } else {
                for (size_t i = 0; i < got; i++) uval |= ((uint64_t)buf[i]) << (i * 8);
            }
            ih_jw_kv_bool(w, "has_value", 1);
            if (!tif.empty() && tif.is_signed()) {
                int64_t sval = 0;
                switch (got) {
                    case 1: sval = (int64_t)(int8_t)uval; break;
                    case 2: sval = (int64_t)(int16_t)uval; break;
                    case 4: sval = (int64_t)(int32_t)uval; break;
                    case 8: sval = (int64_t)uval; break;
                }
                ih_jw_kv_i64(w, "value", sval);
            } else {
                ih_jw_kv_u64(w, "value", uval);
            }
        } else {
            ih_jw_kv_bool(w, "has_value", 1);
        }
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_name(uint64_t ea, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        qstring name;
        get_ea_name(&name, (ea_t)ea);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_str(w, "name", name.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_rename(uint64_t ea, const char *name, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (!set_name((ea_t)ea, name, SN_CHECK))
            return fail_cstr(err, "Failed to rename (name may be invalid or duplicate)");
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_str(w, "name", name);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_get_comment(
    uint64_t ea, int repeatable, int pseudocode,
    int has_func, uint64_t func_ea, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (pseudocode) {
            if (!hexrays_available())
                return fail_cstr(err, "Hex-Rays decompiler is not available");
            ea_t fea = has_func ? get_func_start((ea_t)func_ea) : get_func_start((ea_t)ea);
            if (fea == BADADDR) return fail_cstr(err, "no function containing address");
            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(fea, &hf);
            if (!cfunc) return fail_msg(err, format_hexrays_failure(hf));
            treeloc_t loc;
            loc.ea = (ea_t)ea;
            loc.itp = ITP_SEMI;
            const char *cmt = cfunc->get_user_cmt(loc, RETRIEVE_ONCE);
            if (!cmt) {
                loc.itp = ITP_EMPTY;
                cmt = cfunc->get_user_cmt(loc, RETRIEVE_ONCE);
            }
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_ea(w, "func_ea", (uint64_t)fea);
            ih_jw_kv_bool(w, "pseudocode", 1);
            ih_jw_kv_str(w, "comment", cmt ? cmt : "");
            ih_jw_obj_end(w);
            return 0;
        }
        qstring cmt;
        get_cmt(&cmt, (ea_t)ea, repeatable != 0);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_bool(w, "repeatable", repeatable != 0);
        ih_jw_kv_bool(w, "pseudocode", 0);
        ih_jw_kv_str(w, "comment", cmt.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_set_comment(
    uint64_t ea, const char *comment, int repeatable, int append,
    int pseudocode, int has_func, uint64_t func_ea,
    ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        if (pseudocode) {
            if (!hexrays_available())
                return fail_cstr(err, "Hex-Rays decompiler is not available");
            ea_t fea = has_func ? get_func_start((ea_t)func_ea) : get_func_start((ea_t)ea);
            if (fea == BADADDR) return fail_cstr(err, "no function containing address");
            hexrays_failure_t hf;
            cfuncptr_t cfunc = decompile_function(fea, &hf);
            if (!cfunc) return fail_msg(err, format_hexrays_failure(hf));
            treeloc_t loc;
            loc.ea = (ea_t)ea;
            loc.itp = ITP_SEMI;
            std::string final_cmt = comment ? comment : "";
            if (append) {
                const char *existing = cfunc->get_user_cmt(loc, RETRIEVE_ONCE);
                if (existing && *existing)
                    final_cmt = std::string(existing) + " | " + final_cmt;
            }
            cfunc->set_user_cmt(loc, final_cmt.c_str());
            cfunc->save_user_cmts();
            mark_cfunc_dirty(fea);
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_ea(w, "func_ea", (uint64_t)fea);
            ih_jw_kv_bool(w, "pseudocode", 1);
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_kv_str(w, "comment", final_cmt.c_str());
            ih_jw_obj_end(w);
            return 0;
        }
        std::string final_cmt = comment ? comment : "";
        if (append) {
            qstring existing;
            get_cmt(&existing, (ea_t)ea, repeatable != 0);
            if (!existing.empty())
                final_cmt = std::string(existing.c_str()) + " | " + final_cmt;
        }
        bool ok = set_cmt((ea_t)ea, final_cmt.c_str(), repeatable != 0);
        if (!ok) return fail_cstr(err, "Failed to set comment");
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_bool(w, "repeatable", repeatable != 0);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_kv_str(w, "comment", final_cmt.c_str());
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_define_func(uint64_t ea, int has_end, uint64_t end, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        func_entry_info_t existing;
        if (get_func_entry_info(&existing, (ea_t)ea, GFI_NAME) && existing.start_ea == (ea_t)ea) {
            ih_jw_obj_begin(w);
            ih_jw_kv_ea(w, "ea", ea);
            ih_jw_kv_ea(w, "end", (uint64_t)existing.end_ea);
            ih_jw_kv_str(w, "name", existing.get_name());
            ih_jw_kv_bool(w, "already_exists", 1);
            ih_jw_kv_bool(w, "success", 1);
            ih_jw_obj_end(w);
            return 0;
        }
        if (!add_func((ea_t)ea, has_end ? (ea_t)end : BADADDR))
            return fail_cstr(err, "Failed to define function");
        func_entry_info_t created;
        bool has_f = get_func_entry_info(&created, (ea_t)ea, GFI_NAME);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_ea(w, "end", has_f ? (uint64_t)created.end_ea : 0);
        ih_jw_kv_str(w, "name", has_f ? created.get_name() : "");
        ih_jw_kv_bool(w, "already_exists", 0);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_define_code(uint64_t ea, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        insn_t insn;
        int len = create_insn((ea_t)ea, &insn);
        if (len <= 0) return fail_cstr(err, "Failed to create instruction");
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_i64(w, "size", len);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

int ih_abi_undefine(uint64_t ea, uint64_t size, ih_jw_t *w, ih_err_t *err)
{
    IH_ABI_TRY {
        asize_t sz = (size == 0) ? get_item_size((ea_t)ea) : (asize_t)size;
        del_items((ea_t)ea, DELIT_SIMPLE, sz);
        ih_jw_obj_begin(w);
        ih_jw_kv_ea(w, "ea", ea);
        ih_jw_kv_u64(w, "size", (uint64_t)sz);
        ih_jw_kv_bool(w, "success", 1);
        ih_jw_obj_end(w);
        return 0;
    } IH_ABI_CATCH(err)
}

} // extern "C"
