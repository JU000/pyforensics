/* Print structure offsets of a CPython release build as JSON.
 *
 * Built against a configured (not compiled) CPython source tree:
 *   cc -DPy_BUILD_CORE -I. -IInclude -IInclude/internal offsets.c -o offsets
 *
 * The JSON mirrors the _Py_DebugOffsets field names (3.13+) so the same walker
 * code consumes both. Fields that do not exist in a version are omitted.
 * Extra (non-_Py_DebugOffsets) fields describe indirections that older
 * versions need, e.g. 3.11/3.12 tstate->cframe->current_frame.
 */
#define Py_BUILD_CORE 1
#include "Python.h"
#if PY_VERSION_HEX >= 0x03090000
#include "pycore_runtime.h"
#include "pycore_interp.h"
#endif
#include "pycore_pystate.h"   /* 3.8: _PyRuntimeState and struct _is live here */
#if PY_VERSION_HEX >= 0x030B0000
#include "cpython/longintrepr.h"
#else
#include "longintrepr.h"
#endif
#if PY_VERSION_HEX >= 0x030B0000
#include "pycore_frame.h"
#endif
#if PY_VERSION_HEX >= 0x030B0000
#include "pycore_dict.h"
#endif
#if PY_VERSION_HEX >= 0x030C0000
#include "pycore_object.h"      /* MANAGED_DICT_OFFSET */
#include "pycore_obmalloc.h"
#else
/* Objects/obmalloc.c (3.8-3.11): the pool header and size constants are private
 * there; mirrored verbatim for 64-bit builds (3.10+: WITH_PYMALLOC_RADIX_TREE,
 * the default, enables USE_LARGE_POOLS). */
struct pool_header {
    union { void *_padding; unsigned int count; } ref;
    void *freeblock;
    struct pool_header *nextpool;
    struct pool_header *prevpool;
    unsigned int arenaindex;
    unsigned int szidx;
    unsigned int nextoffset;
    unsigned int maxnextoffset;
};
#define ALIGNMENT 16
#define SMALL_REQUEST_THRESHOLD 512
#if PY_VERSION_HEX >= 0x030A0000
#define POOL_SIZE (1 << 14)
#define ARENA_SIZE (1 << 20)
#else
#define POOL_SIZE 4096
#define ARENA_SIZE (256 << 10)
#endif
#define POOL_OVERHEAD ((sizeof(struct pool_header) + ALIGNMENT - 1) & ~(size_t)(ALIGNMENT - 1))
#endif
#if PY_VERSION_HEX >= 0x030D0000
#define NEED_OPCODE_METADATA
#include "pycore_opcode_metadata.h"
#elif PY_VERSION_HEX >= 0x030B0000
#define NEED_OPCODE_TABLES
#include "pycore_opcode.h"
#endif
#if PY_VERSION_HEX < 0x030B0000
#include "frameobject.h"
#endif
#if PY_VERSION_HEX < 0x030B0000
#include "Objects/dict-common.h"   /* PyDictKeysObject / PyDictKeyEntry (private before 3.11) */
#endif
#if PY_VERSION_HEX >= 0x030A0000
#include "pycore_moduleobject.h"
#else
/* Objects/moduleobject.c (3.8/3.9) - the struct is private there; mirrored verbatim. */
typedef struct {
    PyObject_HEAD
    PyObject *md_dict;
    struct PyModuleDef *md_def;
    void *md_state;
    PyObject *md_weaklist;
    PyObject *md_name;
} PyModuleObject;
#endif
#if PY_VERSION_HEX >= 0x030D0000
#include "pycore_genobject.h"   /* PyGenObject is internal since 3.13 */
#include "pycore_code.h"        /* CO_FAST_* */
#endif
#if PY_VERSION_HEX >= 0x030E0000
#include "pycore_stackref.h"    /* Py_TAG_BITS: _PyStackRef tag of frame slots (3.14+) */
#endif
#if PY_VERSION_HEX >= 0x030E0000
#include "pycore_audit.h"       /* _Py_AuditHookEntry (3.14+) */
#endif
#if PY_VERSION_HEX < 0x030C0000
#include "pycore_accu.h"        /* _PyAccu: io.StringIO's accumulator up to 3.11 */
#endif
#include "structmember.h"   /* PyMemberDef, T_OBJECT_EX (__slots__ descriptors) */

/* Modules/_collectionsmodule.c, Modules/_io/stringio.c, Modules/_io/bytesio.c: these object
 * structs are private to their C files; the leading members (all that is read) are mirrored
 * verbatim. The deque block has the same layout in 3.8-3.15. */
#define PYF_BLOCKLEN 64
typedef struct PYF_BLOCK {
    struct PYF_BLOCK *leftlink;
    PyObject *data[PYF_BLOCKLEN];
    struct PYF_BLOCK *rightlink;
} pyf_block;
typedef struct {
    PyObject_VAR_HEAD
    pyf_block *leftblock;
    pyf_block *rightblock;
    Py_ssize_t leftindex;
    Py_ssize_t rightindex;
    size_t state;
    Py_ssize_t maxlen;
} pyf_deque;
typedef struct {
    PyObject_HEAD
    Py_UCS4 *buf;
    Py_ssize_t pos;
    Py_ssize_t string_size;
    size_t buf_size;
    int state;                  /* STATE_REALIZED 1, STATE_ACCUMULATING 2 */
#if PY_VERSION_HEX < 0x030C0000
    _PyAccu accu;
#elif PY_VERSION_HEX < 0x030E0000
    _PyUnicodeWriter writer;
#else
    PyUnicodeWriter *writer;    /* really a _PyUnicodeWriter * */
#endif
} pyf_stringio;
typedef struct {
    PyObject_HEAD
    PyObject *buf;
    Py_ssize_t pos;
    Py_ssize_t string_size;
} pyf_bytesio;
/* Modules/_decimal/_decimal.c (PyDecObject) and libmpdec's mpdecimal.h (mpd_t, CONFIG_64),
 * mirrored verbatim; the same in 3.8-3.15. mpd_ssize_t is int64_t, mpd_uint_t is uint64_t. */
#include <stdint.h>
typedef struct {
    uint8_t flags;
    int64_t exp;
    int64_t digits;
    int64_t len;
    int64_t alloc;
    uint64_t *data;             /* least significant word first */
} pyf_mpd;
typedef struct {
    PyObject_HEAD
    Py_hash_t hash;
    pyf_mpd dec;
    uint64_t data[4];
} pyf_decimal;
#include <stddef.h>
#include <string.h>
#include <stdio.h>

static int first_struct = 1, first_field;
static void begin(const char *name) {
    printf("%s\n  \"%s\": {", first_struct ? "" : ",", name);
    first_struct = 0; first_field = 1;
}
static void field(const char *name, unsigned long value) {
    printf("%s\"%s\": %lu", first_field ? "" : ", ", name, value);
    first_field = 0;
}
static void end(void) { printf("}"); }
#define F(name, expr) field(name, (unsigned long)(expr))
static void sfield(const char *name, long value) {
    printf("%s\"%s\": %ld", first_field ? "" : ", ", name, value);
    first_field = 0;
}
#define S(name, expr) sfield(name, (long)(expr))
/* Lowest set bit / number of set bits of a zeroed struct after one bitfield was
 * assigned, counted from byte offset `at` (little-endian). */
static long bitpos(const void *obj, size_t at, size_t len) {
    const unsigned char *p = (const unsigned char *)obj + at;
    for (size_t i = 0; i < len * 8; i++)
        if (p[i / 8] & (1u << (i % 8))) return (long)i;
    return -1;
}
static long bitcount(const void *obj, size_t at, size_t len) {
    const unsigned char *p = (const unsigned char *)obj + at;
    long n = 0;
    for (size_t i = 0; i < len * 8; i++) n += (p[i / 8] >> (i % 8)) & 1;
    return n;
}

int main(void) {
    printf("{\n  \"version_hex\": %lu,\n  \"version\": \"%s\",", (unsigned long)PY_VERSION_HEX, PY_VERSION);
    first_struct = 1;
    printf("\n  \"fields\": {");

    begin("runtime_state");
    F("size", sizeof(_PyRuntimeState));
    F("interpreters_head", offsetof(_PyRuntimeState, interpreters.head));
    F("interpreters_main", offsetof(_PyRuntimeState, interpreters.main));
    end();

    begin("interpreter_state");
    F("size", sizeof(PyInterpreterState));
    F("id", offsetof(PyInterpreterState, id));
    F("next", offsetof(PyInterpreterState, next));
#if PY_VERSION_HEX >= 0x030B0000
    F("threads_head", offsetof(PyInterpreterState, threads.head));
#else
    F("threads_head", offsetof(PyInterpreterState, tstate_head));
#endif
#if PY_VERSION_HEX >= 0x030C0000
    F("imports_modules", offsetof(PyInterpreterState, imports.modules));
#else
    F("imports_modules", offsetof(PyInterpreterState, modules));
#endif
    F("sysdict", offsetof(PyInterpreterState, sysdict));
    F("builtins", offsetof(PyInterpreterState, builtins));
    end();

    begin("thread_state");
    F("size", sizeof(PyThreadState));
    F("prev", offsetof(PyThreadState, prev));
    F("next", offsetof(PyThreadState, next));
    F("interp", offsetof(PyThreadState, interp));
    F("thread_id", offsetof(PyThreadState, thread_id));
    /* unsigned long: 8 bytes on LP64 (Linux), 4 on LLP64 (Windows) */
    F("thread_id_size", sizeof(((PyThreadState *)0)->thread_id));
#if PY_VERSION_HEX >= 0x030B0000
    F("native_thread_id", offsetof(PyThreadState, native_thread_id));
    F("native_thread_id_size", sizeof(((PyThreadState *)0)->native_thread_id));
#endif
#if PY_VERSION_HEX >= 0x030D0000
    F("current_frame", offsetof(PyThreadState, current_frame));
#elif PY_VERSION_HEX >= 0x030B0000
    F("cframe", offsetof(PyThreadState, cframe));   /* -> _PyCFrame.current_frame */
#else
    F("frame", offsetof(PyThreadState, frame));     /* PyFrameObject * */
#endif
    end();

    /* --- hook / interposition points (python.hooks) --- */
    begin("hooks");
    F("tstate_c_profilefunc", offsetof(PyThreadState, c_profilefunc));
    F("tstate_c_tracefunc", offsetof(PyThreadState, c_tracefunc));
    F("tstate_c_profileobj", offsetof(PyThreadState, c_profileobj));
    F("tstate_c_traceobj", offsetof(PyThreadState, c_traceobj));
    F("interp_audit_hooks", offsetof(PyInterpreterState, audit_hooks));
    F("interp_eval_frame", offsetof(PyInterpreterState, eval_frame));
#if PY_VERSION_HEX >= 0x030C0000
    F("interp_import_func", offsetof(PyInterpreterState, imports.import_func));
#else
    F("interp_import_func", offsetof(PyInterpreterState, import_func));
#endif
#if PY_VERSION_HEX >= 0x030D0000
    F("interp_codec_search_path", offsetof(PyInterpreterState, codecs.search_path));
#else
    F("interp_codec_search_path", offsetof(PyInterpreterState, codec_search_path));
#endif
#if PY_VERSION_HEX >= 0x030C0000
    F("runtime_audit_hook_head", offsetof(_PyRuntimeState, audit_hooks.head));
    F("interp_sys_profiling_threads", offsetof(PyInterpreterState, sys_profiling_threads));
    F("interp_sys_tracing_threads", offsetof(PyInterpreterState, sys_tracing_threads));
    F("interp_monitoring_callables", offsetof(PyInterpreterState, monitoring_callables));
    F("interp_monitoring_tool_names", offsetof(PyInterpreterState, monitoring_tool_names));
    F("monitoring_tool_ids", PY_MONITORING_TOOL_IDS);
    F("monitoring_events", _PY_MONITORING_EVENTS);
#else
    F("runtime_audit_hook_head", offsetof(_PyRuntimeState, audit_hook_head));
#endif
    F("audit_entry_next", offsetof(_Py_AuditHookEntry, next));
    F("audit_entry_func", offsetof(_Py_AuditHookEntry, hookCFunction));
    F("audit_entry_userdata", offsetof(_Py_AuditHookEntry, userData));
    F("cfunc_m_ml", offsetof(PyCFunctionObject, m_ml));
    F("cfunc_m_self", offsetof(PyCFunctionObject, m_self));
    F("cfunc_m_module", offsetof(PyCFunctionObject, m_module));
    F("methoddef_ml_name", offsetof(PyMethodDef, ml_name));
    F("methoddef_ml_meth", offsetof(PyMethodDef, ml_meth));
    F("method_im_func", offsetof(PyMethodObject, im_func));
    F("method_im_self", offsetof(PyMethodObject, im_self));
    end();

#if PY_VERSION_HEX >= 0x030C0000
    /* sys.monitoring event ids (the enum moved between 3.12 and 3.14) */
    begin("monitoring_event_ids");
#define EV(n) F(#n, PY_MONITORING_EVENT_##n)
    EV(PY_START); EV(PY_RESUME); EV(PY_RETURN); EV(PY_YIELD); EV(CALL); EV(LINE);
    EV(INSTRUCTION); EV(JUMP); EV(STOP_ITERATION); EV(RAISE); EV(EXCEPTION_HANDLED);
    EV(PY_UNWIND); EV(PY_THROW); EV(RERAISE); EV(C_RETURN); EV(C_RAISE);
#ifdef PY_MONITORING_EVENT_BRANCH
    EV(BRANCH);
#endif
#ifdef PY_MONITORING_EVENT_BRANCH_LEFT
    EV(BRANCH_LEFT); EV(BRANCH_RIGHT);
#endif
#undef EV
    end();
#endif

#if PY_VERSION_HEX >= 0x030B0000 && PY_VERSION_HEX < 0x030D0000
    begin("cframe");
    F("current_frame", offsetof(_PyCFrame, current_frame));
    end();
#endif

    begin("float_object");
    F("size", sizeof(PyFloatObject));
    F("ob_fval", offsetof(PyFloatObject, ob_fval));
    end();

    /* code constants: complex (all versions), slice (3.14+ marshal TYPE_SLICE) */
    begin("complex_object");
    F("size", sizeof(PyComplexObject));
    F("cval", offsetof(PyComplexObject, cval));
    end();

    begin("slice_object");
    F("size", sizeof(PySliceObject));
    F("start", offsetof(PySliceObject, start));
    F("stop", offsetof(PySliceObject, stop));
    F("step", offsetof(PySliceObject, step));
    end();

    begin("long_object");
    F("size", sizeof(PyLongObject));
#if PY_VERSION_HEX >= 0x030C0000
    F("lv_tag", offsetof(PyLongObject, long_value.lv_tag));
    F("ob_digit", offsetof(PyLongObject, long_value.ob_digit));
#else
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("ob_digit", offsetof(PyLongObject, ob_digit));
#endif
    F("digit_size", sizeof(digit));
    F("digit_bits", PyLong_SHIFT);
    end();

    begin("tuple_object");
    F("size", sizeof(PyTupleObject));
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("ob_item", offsetof(PyTupleObject, ob_item));
    end();

    begin("list_object");
    F("size", sizeof(PyListObject));
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("ob_item", offsetof(PyListObject, ob_item));
    end();

    begin("function_object");
    F("size", sizeof(PyFunctionObject));
    F("func_code", offsetof(PyFunctionObject, func_code));
    F("func_name", offsetof(PyFunctionObject, func_name));
    F("func_qualname", offsetof(PyFunctionObject, func_qualname));
    F("func_globals", offsetof(PyFunctionObject, func_globals));
    F("func_module", offsetof(PyFunctionObject, func_module));
    F("func_closure", offsetof(PyFunctionObject, func_closure));
    F("func_defaults", offsetof(PyFunctionObject, func_defaults));
    F("func_kwdefaults", offsetof(PyFunctionObject, func_kwdefaults));
    end();

    begin("pyobject");
    F("size", sizeof(PyObject));
    F("ob_type", offsetof(PyObject, ob_type));
    end();

    /* GC-tracked objects are allocated with a PyGC_Head in front of the
     * PyObject (and, 3.11+, a two-pointer dict/values or dict/weakref
     * pre-header in front of that for managed-dict types), so inside a
     * pymalloc block the object header is not at offset 0. */
    begin("gc_object");
    F("head_size", sizeof(PyGC_Head));
#if PY_VERSION_HEX >= 0x030B0000
    F("managed_preheader", 2 * sizeof(PyObject *));
#endif
    end();

    /* Instance attributes of managed-dict types (3.11+), relative to the object.
     *  3.11: dict at -3 words, values (split table) at -4 words.
     *  3.12: PyDictOrValues at -3 words; bit 0 set = PyDictValues pointer.
     *  3.13+: PyManagedDictPointer at -3 words; values inline at tp_basicsize. */
    begin("managed_dict");
#if PY_VERSION_HEX >= 0x030D0000
    S("dict_offset", MANAGED_DICT_OFFSET);
    F("inline_values", 1);
    F("values_capacity", offsetof(PyDictValues, capacity));
    F("values_size", offsetof(PyDictValues, size));
    F("values_embedded", offsetof(PyDictValues, embedded));
    F("values_valid", offsetof(PyDictValues, valid));
    F("values_values", offsetof(PyDictValues, values));
    F("flag_inline_values", Py_TPFLAGS_INLINE_VALUES);
    F("flag_managed_dict", Py_TPFLAGS_MANAGED_DICT);
#elif PY_VERSION_HEX >= 0x030C0000
    /* _PyObject_DictOrValuesPointer(obj): ((PyDictOrValues *)obj) - 3 */
    S("dict_offset", -3 * (long)sizeof(PyDictOrValues));
    F("dict_or_values", 1);
    F("values_values", offsetof(PyDictValues, values));
    F("flag_managed_dict", Py_TPFLAGS_MANAGED_DICT);
#elif PY_VERSION_HEX >= 0x030B0000
    S("dict_offset", -3 * (long)sizeof(PyObject *));
    S("values_offset", -4 * (long)sizeof(PyObject *));
    F("values_values", offsetof(PyDictValues, values));
    F("flag_managed_dict", Py_TPFLAGS_MANAGED_DICT);
#else
    F("none", 1);
#endif
    end();

    begin("stackref");
#if PY_VERSION_HEX >= 0x030E0000
    F("tag_mask", Py_TAG_BITS);
#else
    F("tag_mask", 0);
#endif
    end();

    begin("member_descr");   /* __slots__: type's tp_dict -> member_descriptor -> PyMemberDef */
    F("d_member", offsetof(PyMemberDescrObject, d_member));
    F("def_name", offsetof(PyMemberDef, name));
    F("def_type", offsetof(PyMemberDef, type));
    F("def_offset", offsetof(PyMemberDef, offset));
    F("def_flags", offsetof(PyMemberDef, flags));
    F("type_object", T_OBJECT);
    F("type_object_ex", T_OBJECT_EX);
    F("flag_readonly", READONLY);
    end();

    begin("cell_object");
    F("ob_ref", offsetof(PyCellObject, ob_ref));
    end();

    begin("set_object");
    F("size", sizeof(PySetObject));
    F("used", offsetof(PySetObject, used));
    F("mask", offsetof(PySetObject, mask));
    F("table", offsetof(PySetObject, table));
    F("entry_size", sizeof(setentry));
    F("entry_key", offsetof(setentry, key));
    end();

    begin("gen_object");
#if PY_VERSION_HEX >= 0x030B0000
    F("iframe", offsetof(PyGenObject, gi_iframe));
    F("frame_state", offsetof(PyGenObject, gi_frame_state));
    S("state_created", FRAME_CREATED);
    S("state_suspended", FRAME_SUSPENDED);
#if PY_VERSION_HEX >= 0x030D0000
    S("state_suspended_yield_from", FRAME_SUSPENDED_YIELD_FROM);
#endif
#if PY_VERSION_HEX >= 0x030F0000
    S("state_suspended_yield_from_locked", FRAME_SUSPENDED_YIELD_FROM_LOCKED);
#endif
    S("state_executing", FRAME_EXECUTING);
#if PY_VERSION_HEX < 0x030F0000
    S("state_completed", FRAME_COMPLETED);
#endif
    S("state_cleared", FRAME_CLEARED);
#else
    F("frame", offsetof(PyGenObject, gi_frame));
#endif
    F("name", offsetof(PyGenObject, gi_name));
    F("qualname", offsetof(PyGenObject, gi_qualname));
    end();

    begin("obmalloc");
    F("alignment", ALIGNMENT);
    F("small_request_threshold", SMALL_REQUEST_THRESHOLD);
    F("pool_size", POOL_SIZE);
    F("pool_overhead", POOL_OVERHEAD);
    F("arena_size", ARENA_SIZE);
    F("pool_count", offsetof(struct pool_header, ref));
    F("pool_freeblock", offsetof(struct pool_header, freeblock));
    F("pool_arenaindex", offsetof(struct pool_header, arenaindex));
    F("pool_szidx", offsetof(struct pool_header, szidx));
    F("pool_nextoffset", offsetof(struct pool_header, nextoffset));
    F("pool_maxnextoffset", offsetof(struct pool_header, maxnextoffset));
    end();

    begin("type_object");
    F("size", sizeof(PyTypeObject));
    F("tp_name", offsetof(PyTypeObject, tp_name));
    F("tp_flags", offsetof(PyTypeObject, tp_flags));
    F("tp_basicsize", offsetof(PyTypeObject, tp_basicsize));
    F("tp_dictoffset", offsetof(PyTypeObject, tp_dictoffset));
    F("tp_base", offsetof(PyTypeObject, tp_base));
    F("tp_dict", offsetof(PyTypeObject, tp_dict));
    F("tp_mro", offsetof(PyTypeObject, tp_mro));
    F("tp_dealloc", offsetof(PyTypeObject, tp_dealloc));
    F("tp_finalize", offsetof(PyTypeObject, tp_finalize));
    F("tp_del", offsetof(PyTypeObject, tp_del));
    F("ht_name", offsetof(PyHeapTypeObject, ht_name));
    F("ht_qualname", offsetof(PyHeapTypeObject, ht_qualname));
    F("ht_cached_keys", offsetof(PyHeapTypeObject, ht_cached_keys));
    F("tp_weaklistoffset", offsetof(PyTypeObject, tp_weaklistoffset));
    F("flag_heaptype", Py_TPFLAGS_HEAPTYPE);
    end();

    begin("module_object");
    F("size", sizeof(PyModuleObject));
    F("md_dict", offsetof(PyModuleObject, md_dict));
#if PY_VERSION_HEX >= 0x030F0000
    /* 3.15: md_def became md_token (the PyModuleDef when md_token_is_def, else the
     * extension's token); non-NULL for extension / C modules either way */
    F("md_def", offsetof(PyModuleObject, md_token));
    F("md_token_is_def", offsetof(PyModuleObject, md_token_is_def));
#else
    F("md_def", offsetof(PyModuleObject, md_def));
#endif
    F("md_name", offsetof(PyModuleObject, md_name));
    end();

    /* Dict keys tables. Entries start after the index table:
     *   <=3.10  dk_indices + dk_size * index_width(dk_size)
     *   3.11+   dk_indices + (1 << dk_log2_index_bytes); dk_kind: 0 general, 1 unicode, 2 split */
    begin("dict_keys");
    F("size", sizeof(PyDictKeysObject));
    F("dk_refcnt", offsetof(PyDictKeysObject, dk_refcnt));
#if PY_VERSION_HEX >= 0x030B0000
    F("dk_log2_size", offsetof(PyDictKeysObject, dk_log2_size));
    F("dk_log2_index_bytes", offsetof(PyDictKeysObject, dk_log2_index_bytes));
    F("dk_kind", offsetof(PyDictKeysObject, dk_kind));
#else
    F("dk_size", offsetof(PyDictKeysObject, dk_size));
#endif
    F("dk_nentries", offsetof(PyDictKeysObject, dk_nentries));
    F("dk_indices", offsetof(PyDictKeysObject, dk_indices));
    F("entry_size", sizeof(PyDictKeyEntry));
    F("entry_hash", offsetof(PyDictKeyEntry, me_hash));
    F("entry_key", offsetof(PyDictKeyEntry, me_key));
    F("entry_value", offsetof(PyDictKeyEntry, me_value));
#if PY_VERSION_HEX >= 0x030B0000
    F("unicode_entry_size", sizeof(PyDictUnicodeEntry));
    F("unicode_entry_key", offsetof(PyDictUnicodeEntry, me_key));
    F("unicode_entry_value", offsetof(PyDictUnicodeEntry, me_value));
    F("values_values", offsetof(PyDictValues, values));
#endif
    end();

    /* GC lists: offsets of each list head (a PyGC_Head) inside the interpreter
     * state (3.9+) or _PyRuntimeState (3.8). */
    begin("gc_state");
#if PY_VERSION_HEX >= 0x03090000
    F("in_runtime", 0);
    F("generations", offsetof(PyInterpreterState, gc.generations));
    F("permanent_generation", offsetof(PyInterpreterState, gc.permanent_generation));
#else
    F("in_runtime", 1);
    F("generations", offsetof(_PyRuntimeState, gc.generations));
    F("permanent_generation", offsetof(_PyRuntimeState, gc.permanent_generation));
#endif
    F("generation_size", sizeof(struct gc_generation));
    F("num_generations", NUM_GENERATIONS);
    F("gc_next", offsetof(PyGC_Head, _gc_next));
    F("gc_prev", offsetof(PyGC_Head, _gc_prev));
    F("prev_mask_finalized", _PyGC_PREV_MASK_FINALIZED);
    end();

    begin("dict_object");
    F("size", sizeof(PyDictObject));
    F("ma_keys", offsetof(PyDictObject, ma_keys));
    F("ma_values", offsetof(PyDictObject, ma_values));
    F("ma_used", offsetof(PyDictObject, ma_used));
    end();

    begin("bytes_object");
    F("size", sizeof(PyBytesObject));
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("ob_sval", offsetof(PyBytesObject, ob_sval));
    F("ob_shash", offsetof(PyBytesObject, ob_shash));
    end();

    begin("bytearray_object");
    F("size", sizeof(PyByteArrayObject));
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("ob_alloc", offsetof(PyByteArrayObject, ob_alloc));
    F("ob_bytes", offsetof(PyByteArrayObject, ob_bytes));
    F("ob_start", offsetof(PyByteArrayObject, ob_start));
    end();

    begin("deque_object");
    F("ob_size", offsetof(PyVarObject, ob_size));
    F("leftblock", offsetof(pyf_deque, leftblock));
    F("rightblock", offsetof(pyf_deque, rightblock));
    F("leftindex", offsetof(pyf_deque, leftindex));
    F("rightindex", offsetof(pyf_deque, rightindex));
    F("maxlen", offsetof(pyf_deque, maxlen));
    F("block_data", offsetof(pyf_block, data));
    F("block_rightlink", offsetof(pyf_block, rightlink));
    F("blocklen", PYF_BLOCKLEN);
    end();

    begin("stringio_object");
    F("buf", offsetof(pyf_stringio, buf));
    F("string_size", offsetof(pyf_stringio, string_size));
    F("state", offsetof(pyf_stringio, state));
    F("state_accumulating", 2);
#if PY_VERSION_HEX < 0x030C0000
    F("accu_large", offsetof(pyf_stringio, accu) + offsetof(_PyAccu, large));
    F("accu_small", offsetof(pyf_stringio, accu) + offsetof(_PyAccu, small));
#else
#if PY_VERSION_HEX < 0x030E0000
    F("writer", offsetof(pyf_stringio, writer));
#else
    F("writer_ptr", offsetof(pyf_stringio, writer));
#endif
    F("writer_data", offsetof(_PyUnicodeWriter, data));
    F("writer_kind", offsetof(_PyUnicodeWriter, kind));
    F("writer_pos", offsetof(_PyUnicodeWriter, pos));
#endif
    end();

    begin("bytesio_object");
    F("buf", offsetof(pyf_bytesio, buf));
    F("string_size", offsetof(pyf_bytesio, string_size));
    end();

    begin("decimal_object");
    F("size", sizeof(pyf_decimal));
    F("flags", offsetof(pyf_decimal, dec.flags));
    F("exp", offsetof(pyf_decimal, dec.exp));
    F("digits", offsetof(pyf_decimal, dec.digits));
    F("len", offsetof(pyf_decimal, dec.len));
    F("alloc", offsetof(pyf_decimal, dec.alloc));
    F("data", offsetof(pyf_decimal, dec.data));
    F("flag_neg", 1);           /* MPD_POS / MPD_NEG / MPD_INF / MPD_NAN / MPD_SNAN */
    F("flag_inf", 2);
    F("flag_nan", 4);
    F("flag_snan", 8);
    F("word_digits", 19);       /* MPD_RDIGITS: decimal digits per word (CONFIG_64) */
    end();

    begin("unicode_object");
    F("size", sizeof(PyUnicodeObject));
    F("state", offsetof(PyASCIIObject, state));
    F("length", offsetof(PyASCIIObject, length));
    F("asciiobject_size", sizeof(PyASCIIObject));
    F("compactobject_size", sizeof(PyCompactUnicodeObject));
    {   /* state bitfield layout, probed */
        PyASCIIObject a;
        size_t at = offsetof(PyASCIIObject, state), n = sizeof(a.state);
        memset(&a, 0, sizeof a); a.state.kind = 7;
        F("state_kind_shift", bitpos(&a, at, n)); F("state_kind_bits", bitcount(&a, at, n));
        memset(&a, 0, sizeof a); a.state.compact = 1; F("state_compact_bit", bitpos(&a, at, n));
        memset(&a, 0, sizeof a); a.state.ascii = 1; F("state_ascii_bit", bitpos(&a, at, n));
        memset(&a, 0, sizeof a); a.state.interned = 3;
        F("state_interned_shift", bitpos(&a, at, n)); F("state_interned_bits", bitcount(&a, at, n));
    }
    end();

    begin("code_object");
    F("size", sizeof(PyCodeObject));
    F("filename", offsetof(PyCodeObject, co_filename));
    F("name", offsetof(PyCodeObject, co_name));
    F("argcount", offsetof(PyCodeObject, co_argcount));
    F("posonlyargcount", offsetof(PyCodeObject, co_posonlyargcount));
    F("kwonlyargcount", offsetof(PyCodeObject, co_kwonlyargcount));
    F("nlocals", offsetof(PyCodeObject, co_nlocals));
    F("stacksize", offsetof(PyCodeObject, co_stacksize));
    F("flags", offsetof(PyCodeObject, co_flags));
    F("firstlineno", offsetof(PyCodeObject, co_firstlineno));
    F("consts", offsetof(PyCodeObject, co_consts));
    F("names", offsetof(PyCodeObject, co_names));
#if PY_VERSION_HEX >= 0x030B0000
    F("qualname", offsetof(PyCodeObject, co_qualname));
    F("co_code_adaptive", offsetof(PyCodeObject, co_code_adaptive));
    F("ob_size", offsetof(PyVarObject, ob_size));          /* number of code units */
    F("localsplusnames", offsetof(PyCodeObject, co_localsplusnames));
    F("localspluskinds", offsetof(PyCodeObject, co_localspluskinds));
    F("nlocalsplus", offsetof(PyCodeObject, co_nlocalsplus));
    F("fast_local", CO_FAST_LOCAL);
    F("fast_cell", CO_FAST_CELL);
    F("fast_free", CO_FAST_FREE);
    F("linetable", offsetof(PyCodeObject, co_linetable));
    F("exceptiontable", offsetof(PyCodeObject, co_exceptiontable));
#else
    F("co_code", offsetof(PyCodeObject, co_code));         /* bytes object */
    F("varnames", offsetof(PyCodeObject, co_varnames));
    F("freevars", offsetof(PyCodeObject, co_freevars));
    F("cellvars", offsetof(PyCodeObject, co_cellvars));
#if PY_VERSION_HEX >= 0x030A0000
    F("linetable", offsetof(PyCodeObject, co_linetable));
#else
    F("lnotab", offsetof(PyCodeObject, co_lnotab));
#endif
#endif
    end();

    /* Frames: <=3.10 PyFrameObject (f_back/f_code), 3.11+ _PyInterpreterFrame.
     * Named like _Py_DebugOffsets.interpreter_frame so one walker serves all. */
    begin("interpreter_frame");
#if PY_VERSION_HEX >= 0x030B0000
    F("size", sizeof(_PyInterpreterFrame));
    F("previous", offsetof(_PyInterpreterFrame, previous));
#if PY_VERSION_HEX >= 0x030D0000
    F("executable", offsetof(_PyInterpreterFrame, f_executable));
#else
    F("executable", offsetof(_PyInterpreterFrame, f_code));
#endif
    F("owner", offsetof(_PyInterpreterFrame, owner));
    F("localsplus", offsetof(_PyInterpreterFrame, localsplus));
    F("globals", offsetof(_PyInterpreterFrame, f_globals));
    F("locals", offsetof(_PyInterpreterFrame, f_locals));
    F("frame_obj", offsetof(_PyInterpreterFrame, frame_obj));
#if PY_VERSION_HEX >= 0x030D0000
    F("instr_ptr", offsetof(_PyInterpreterFrame, instr_ptr));    /* next instruction */
    F("funcobj", offsetof(_PyInterpreterFrame, f_funcobj));
#elif PY_VERSION_HEX >= 0x030C0000
    F("prev_instr", offsetof(_PyInterpreterFrame, prev_instr));  /* last instruction */
    F("funcobj", offsetof(_PyInterpreterFrame, f_funcobj));
#else
    F("prev_instr", offsetof(_PyInterpreterFrame, prev_instr));
    F("funcobj", offsetof(_PyInterpreterFrame, f_func));
#endif
#if PY_VERSION_HEX >= 0x030E0000
    F("owned_by_interpreter", FRAME_OWNED_BY_INTERPRETER);
#endif
#if PY_VERSION_HEX >= 0x030C0000 && PY_VERSION_HEX < 0x030F0000
    F("owned_by_cstack", FRAME_OWNED_BY_CSTACK);  /* 3.15: folded into OWNED_BY_INTERPRETER */
#endif
    F("owned_by_generator", FRAME_OWNED_BY_GENERATOR);
    F("codeunit_size", sizeof(_Py_CODEUNIT));
#else
    F("size", sizeof(PyFrameObject));
    F("previous", offsetof(PyFrameObject, f_back));
    F("executable", offsetof(PyFrameObject, f_code));
    F("localsplus", offsetof(PyFrameObject, f_localsplus));
    F("globals", offsetof(PyFrameObject, f_globals));
    F("locals", offsetof(PyFrameObject, f_locals));
    F("lasti", offsetof(PyFrameObject, f_lasti));
    F("lineno", offsetof(PyFrameObject, f_lineno));
#if PY_VERSION_HEX >= 0x030A0000
    F("lasti_unit", sizeof(_Py_CODEUNIT));   /* f_lasti counts code units */
#else
    F("lasti_unit", 1);                      /* f_lasti is a byte offset */
#endif
#endif
    end();

#if PY_VERSION_HEX >= 0x030B0000
    /* Adaptive (specialised) bytecode -> base opcodes, for .pyc reconstruction:
     * only entries that differ (deopt) / are non-zero (inline cache units). */
    begin("opcode_deopt");
    for (int i = 0; i < 256; i++) {
        if (_PyOpcode_Deopt[i] && _PyOpcode_Deopt[i] != i) {
            char k[8]; snprintf(k, sizeof k, "%d", i); field(k, _PyOpcode_Deopt[i]);
        }
    }
    end();
    begin("opcode_caches");
    for (int i = 0; i < 256; i++) {
        if (_PyOpcode_Caches[i]) {
            char k[8]; snprintf(k, sizeof k, "%d", i); field(k, _PyOpcode_Caches[i]);
        }
    }
    end();
#endif
    begin("opcode_meta");
#ifdef PYF_MAGIC
    F("magic_number", PYF_MAGIC);  /* pyc magic, passed in by gen.sh from the source tree */
#endif
    end();

    printf("\n  }\n}\n");
    return 0;
}
