"""Where code really comes from: ``code_claim``, grouping of 1.12 rows, impostor import hooks,
replaced methods. The object layer is stubbed (names, dicts, types by address); the rules are real."""

import types

import pytest

from pyforensics import hooks, structural
from pyforensics.libpaths import LibPaths

FN_CODE, FN_GLOBALS, FN_MODULE, FN_QUAL, FN_NAME = 8, 16, 24, 32, 40
CO_FILE, CO_LINE, TP_DICT, MD_DICT = 8, 16, 8, 8
T_FUNC, T_TYPE, T_SPEC, T_MODULE = 0x1000, 0x2000, 0x3000, 0x4000
COOKIEJAR = "/usr/lib/python3.12/http/cookiejar.py"


class FakeMem(dict):
    def ptr(self, a):
        return self.get(a, 0)

    i32 = ptr


class World:
    def __init__(self):
        self.mem, self.dicts, self.strs, self.typeof, self.names, self.next = FakeMem(), {}, {}, {}, {}, 0x10000
        self.registered, self.paged_out = {}, set()

    def new(self, t=None):
        self.next += 0x100
        self.typeof[self.next] = t
        return self.next

    def str_(self, s):
        a = self.new()
        self.strs[a] = s
        return a

    def dict_(self, **items):
        a = self.new()
        self.dicts[a] = {k: self.str_(v) if isinstance(v, str) else v for k, v in items.items()}
        return a

    def func(self, file, g, name="f", line=1, module=None):
        code, fn = self.new(), self.new(T_FUNC)
        self.mem.update({code + CO_FILE: self.str_(file), code + CO_LINE: line, fn + FN_CODE: code, fn + FN_GLOBALS: g,
                         fn + FN_QUAL: self.str_(name)})
        if module:
            self.mem[fn + FN_MODULE] = self.str_(module)
        return fn

    def cls(self, name, module, **ns):
        c = self.new(T_TYPE)
        self.names[c] = name
        self.mem[c + TP_DICT] = self.dict_(__module__=module, **ns)
        return c

    def module(self, name, **ns):
        m = self.new(T_MODULE)
        self.mem[m + MD_DICT] = self.dict_(__name__=name, **ns)
        self.registered[name] = m
        return m

    def globals_of(self, name):
        return self.mem[self.registered[name] + MD_DICT]

    def structural(self):
        s = structural.Structural.__new__(structural.Structural)
        s.mem, s._claims, s._gitems, s._mod_by_dict, s._registered = self.mem, {}, {}, None, self.registered
        s.fn_code, s.fn_globals, s.fn_module, s.fn_qualname, s.fn_name = FN_CODE, FN_GLOBALS, FN_MODULE, FN_QUAL, FN_NAME
        s.code_file, s.co_firstlineno, s.md_dict, s.tp_dict = CO_FILE, CO_LINE, MD_DICT, TP_DICT
        s.t_func, s.t_type = T_FUNC, T_TYPE
        s.lp = LibPaths(("/usr/lib/python3.12/", "<frozen"), ("/usr/lib/python3/dist-packages/",))
        s.types = types.SimpleNamespace(name=lambda t: self.names.get(t, {T_SPEC: "ModuleSpec", T_FUNC: "function"}.get(t)))
        s.lib_tier = lambda name: "stdlib" if name in ("sys", "http.cookiejar", "logging") else None
        s.dict_str_items = lambda d, limit=0: self.dicts.get(d, {})
        s._str = lambda p, limit=0: self.strs.get(p)
        s._keys_resident = lambda g: g not in self.paged_out
        s._type_of = lambda p: self.typeof.get(p)
        s.module_structure = lambda m: "module" if self.typeof.get(m) == T_MODULE else None
        s.function_structure = lambda fn: self.strs.get(self.mem.ptr(fn + FN_QUAL))
        s._claimed = lambda t: "function"
        s.subclass_of = lambda t, base: t == base
        s.is_heap_type = lambda c: True
        s._library_owned = lambda *a: {}
        return s


@pytest.fixture
def w():
    world = World()
    world.module("http.cookiejar", __file__=COOKIEJAR)
    world.module("__main__", __file__="/srv/app.py")
    return world


def test_disguised_filename_needs_an_import(w):
    s_ = lambda g, file=COOKIEJAR: w.structural().code_claim(w.func(file, g))  # noqa: E731
    # exec(compile(src, stdlib_path), {"__name__": the right module}): the disguise is reported
    assert "no ModuleSpec" in s_(w.dict_(__name__="http.cookiejar", bucket="x"))
    # ... also with a fake __file__, a __spec__ that is no ModuleSpec, or a frozen module's name
    assert s_(w.dict_(__name__="http.cookiejar", __file__=COOKIEJAR, __spec__="fake"))
    assert "frozen module" in s_(w.dict_(__name__="io"), "<frozen io>")
    # a real import whose module was removed from sys.modules
    assert s_(w.dict_(__name__="http.cookiejar", __spec__=w.new(T_SPEC))) is None
    # exec(..., {}) and exec(..., {"__name__": "__main__"}): the file name alone proves nothing
    assert "globals.__name__=None" in s_(w.dict_(bucket="x"))
    assert "globals.__name__='__main__'" in s_(w.dict_(__name__="__main__"))
    assert s_(w.dict_(bucket="x"), "<frozen io>")
    # ... but not a template shipped in a package, or when a key of the globals is paged out
    assert s_(w.dict_(bucket="x"), "/usr/lib/python3/dist-packages/pkg/page.html") is None
    paged = w.dict_(bucket="x")
    w.paged_out.add(paged)
    assert s_(paged) is None
    # the module itself; runpy (leaves a ModuleSpec); a string-compiled function; unreadable globals
    assert s_(w.globals_of("http.cookiejar")) is None
    assert s_(w.dict_(__name__="__main__", __spec__=w.new(T_SPEC))) is None
    assert s_(w.dict_(__name__="x"), "<string>") is None
    assert s_(w.new()) is None
    # another module's namespace (compile(src, stdlib_path) in the script itself)
    assert s_(w.globals_of("__main__")) is not None


def test_keys_resident():
    """A dict entry that cannot be read must not count as a missing ``__name__``."""
    s = structural.Structural.__new__(structural.Structural)
    readable, used = {0x100, 0x200}, {0x1000: 2}
    s.mem = types.SimpleNamespace(read=lambda a, n: b"x" * n if a in readable else None, i64=lambda a: used.get(a))
    entries = [(0x100, 1), (0x200, 1)]
    s.dicts = types.SimpleNamespace(items=lambda g: entries, ma_used=0)
    assert s._keys_resident(0x1000)
    entries.append((0x300, 1))  # key paged out
    assert not s._keys_resident(0x1000)
    del entries[1:]  # part of the table paged out: fewer entries than ma_used
    assert not s._keys_resident(0x1000)


def test_same_code_is_one_row(w):
    fns = [w.func("<template kpi>", w.dict_(render="x"), "render", 1) for _ in range(146)]
    fns += [w.func("<template board>", w.dict_(render="x"), "render", 1)]
    rows = list(w.structural()._dict_only(fns, {}, set(), {}))
    assert [r.address for r in rows] == [fns[0], fns[-1]]
    assert "146 functions with this code in 146 namespace(s)" in rows[0].detail and f"{fns[1]:#x}" in rows[0].detail
    assert "functions with this code" not in rows[1].detail
    assert {r.severity for r in rows} == {"suspicious"}


def _hooks(w, meta_path=()):
    h = hooks.Hooks.__new__(hooks.Hooks)
    s = w.structural()
    h.mem, h.s, h.lp, h.claims, h.co_firstlineno = w.mem, s, s.lp, {}, CO_LINE
    h.lib_prefixes, h.rt = s.lp.stdlib + s.lp.site, types.SimpleNamespace(image=None)
    h.t_method = h.t_cfunc = -1
    h.h = lambda name: 0x80
    h._dict = lambda d: w.dicts.get(d, {})
    h.list_items = lambda lst: list(lst) if isinstance(lst, (list, tuple)) else []
    h.modules = lambda: w.registered
    h.module_dict = lambda n: w.dicts.get(w.mem.ptr(w.registered.get(n, 0) + MD_DICT), {})
    h.o = types.SimpleNamespace(get=lambda *a: None)
    h._modules_complete = lambda: True
    h.interp = types.SimpleNamespace(sysdict=w.dict_(), builtins=w.dict_(), address=0x90000000)
    w.dicts[h.interp.sysdict]["meta_path"] = list(meta_path)
    return h


def _importlib(w):
    m = w.module("_frozen_importlib")
    g = w.mem[m + MD_DICT]
    real = w.cls("BuiltinImporter", "_frozen_importlib",
                 find_spec=w.func("<frozen importlib._bootstrap>", g, "BuiltinImporter.find_spec"))
    w.dicts[g]["BuiltinImporter"] = real
    return real


def test_impostor_finder(w):
    real = _importlib(w)
    ns = w.dict_(__name__="_io", src="FAKE")
    fake = w.cls("BuiltinImporter", "_frozen_importlib", find_spec=w.func("<frozen io>", ns, "BuiltinImporter.find_spec"))
    inst = w.new(fake)
    rows = list(_hooks(w, [inst, fake, real])._import_hooks())
    assert [(r.target, r.severity) for r in rows] == [("meta_path[0]", "suspicious"), ("meta_path[1]", "suspicious")]
    assert "importlib installs the class" in rows[0].detail and "does not hold it" in rows[0].detail
    assert "not the class importlib defines" in rows[1].detail


def test_default_finder_without_importlib_in_memory(w):
    # importlib's namespace is paged out: a class of that name is not accused, an instance still is
    cls = w.cls("BuiltinImporter", "_frozen_importlib")
    assert [r.target for r in _hooks(w, [cls, w.new(cls)])._import_hooks()] == ["meta_path[1]"]


def test_replaced_method(w):
    main, deco = w.globals_of("__main__"), w.module("mylib.deco", __file__="/srv/mylib/deco.py")
    hidden, stray = w.dict_(__name__="http.cookiejar", bucket="x"), w.dict_(__name__="patch", k="x")
    cls = w.cls("Auth", "__main__",
                login=w.func("/srv/app.py", main, "Auth.login"),
                verify=w.func(COOKIEJAR, hidden, "Auth.verify"),  # Auth.verify = wrapper, disguised
                check=w.func("/tmp/p.py", stray, "check"),  # not disguised, but no module's namespace
                logged=w.func("/srv/mylib/deco.py", w.mem[deco + MD_DICT], "Auth.logged"),  # @functools.wraps decorator
                __init__=w.func("<string>", w.dict_(x="y"), "Auth.__init__"),  # dataclass
                make=w.func(COOKIEJAR, w.globals_of("http.cookiejar"), "make"))  # borrowed stdlib function
    w.dicts[main]["Auth"] = w.dicts[main]["Alias"] = cls  # one class, two names: one set of rows
    rows = list(_hooks(w)._methods())
    assert [(r.mechanism, r.severity) for r in rows] == [("__main__.Auth.verify", "suspicious"),
                                                         ("__main__.Auth.check", "suspicious")]
    assert "no ModuleSpec" in rows[0].detail and "no module's namespace" in rows[1].detail


# ------------------------------------------------ tampering behind the name --
CO_CONSTS, MRO, IM_FUNC, T_METHOD, T_CODE = 0x18, 0x20, 0x80, 0x5000, 0x6000


def _tamper(w, instances=()):
    """``_hooks`` plus what the newer checks read: MROs, instance attributes, code constants."""
    h = _hooks(w)
    h.co_consts, h.t_method, h.s.t_code = CO_CONSTS, T_METHOD, T_CODE
    h._class_fns, h._instances, attrs = {}, {}, {}
    for t, obj, a in instances:
        h._instances.setdefault(t, []).append(obj)
        attrs[obj] = list(a.items())
    h._mro = lambda t: [t] + ([w.mem[t + MRO]] if w.mem.ptr(t + MRO) else [])
    h.v = types.SimpleNamespace(_storage_attrs=lambda o, t: attrs.get(o, []), slot_attrs=lambda o, t: attrs.get(o, []),
                                tuple_items=lambda p, limit=0: p if isinstance(p, list) else w.mem.get(("tuple", p), []),
                                closure=lambda fn: w.mem.get(("cells", fn), []),
                                render=lambda p, depth=0: str(p), dict_items=lambda d: d.items())
    h.s.is_heap_type = lambda c: c not in (T_FUNC, T_METHOD, T_TYPE, T_CODE)
    return h


def _method(w, fn):
    m = w.new(T_METHOD)
    w.mem[m + IM_FUNC] = fn
    return m


def _nest(w, outer, *inner):
    """Make the code of ``inner`` functions constants of ``outer``'s code."""
    code, t = w.mem[outer + FN_CODE], w.new()
    codes = [w.mem[f + FN_CODE] for f in inner]
    for c in codes:
        w.typeof[c] = T_CODE
    w.mem[code + CO_CONSTS] = t
    w.mem[("tuple", t)] = codes


def test_code_swap(w):
    core = w.module("core", __file__="/srv/core.py")
    g = w.mem[core + MD_DICT]
    w.dicts[g].update(
        ok=w.func("/srv/core.py", g, "ok"), swapped=w.func("/srv/conf/policy.py", g, "swapped", 33),
        generated=w.func("<string>", g, "generated"),
        User=w.cls("User", "core", check=w.func("/tmp/x.py", g, "User.check"), title=w.func("/srv/core.py", g, "User.title")))
    built = w.module("frozenapp", __file__="/srv/frozenapp.pyc")  # sourceless: the build machine's path is normal
    w.dicts[w.mem[built + MD_DICT]]["f"] = w.func("/build/frozenapp.py", w.mem[built + MD_DICT], "f")
    main = w.globals_of("__main__")
    w.dicts[main]["rel"] = w.func("app.py", main, "rel")  # script started with a relative name
    rows = list(_tamper(w)._code_swap())
    assert [(r.mechanism, r.severity) for r in rows] == [("core.swapped", "suspicious"), ("core.User.check", "suspicious")]
    assert rows[0].origin == "/srv/conf/policy.py:33" and "'core' (/srv/core.py)" in rows[0].detail


def test_instance_method_hides_class_method(w):
    main, jar = w.globals_of("__main__"), w.globals_of("http.cookiejar")
    base_run = w.func("/srv/app.py", main, "Base.run")
    base = w.cls("Base", "__main__", run=base_run)
    fast = w.func("/srv/app.py", main, "Bot.fast")
    bot = w.cls("Bot", "__main__", on_message=w.func("/srv/app.py", main, "Bot.on_message"), fast=fast,
                run=w.func("/srv/app.py", main, "Bot.run"))
    w.mem[bot + MRO] = base
    lib = w.cls("Jar", "http.cookiejar", hosts=w.func(COOKIEJAR, jar, "Jar.hosts"))
    evil = w.func("/srv/app.py", main, "_dispatch", 16)
    a, b, c = w.new(bot), w.new(bot), w.new(lib)
    h = _tamper(w, [(bot, a, {"on_message": _method(w, evil), "callback": evil}),  # callback hides nothing
                    (bot, b, {"on_message": _method(w, fast), "run": _method(w, base_run)}),  # the class's own code
                    (lib, c, {"hosts": w.func(COOKIEJAR, jar, "Jar.__init__.<locals>.<lambda>")})])  # like ipaddress
    rows = list(h._instance_methods())
    assert [(r.mechanism, r.target, r.severity) for r in rows] == [
        ("__main__.Bot.on_message", f"instance {a:#x}", "suspicious")]
    h._instances[bot] += [d := w.new(bot)]  # the same function on another instance: still one row
    seen = h.v._storage_attrs
    h.v._storage_attrs = lambda o, t: [("on_message", evil)] if o == d else seen(o, t)
    row, = h._instance_methods()
    assert f"2 instances, also {d:#x}" in row.detail


def test_decorator_needs_a_reference_in_the_module(w):
    main, deco = w.globals_of("__main__"), w.module("retry", __file__="/srv/vendor/retry.py")
    g = w.mem[deco + MD_DICT]
    outer, wrapper = w.func("/srv/vendor/retry.py", g, "retry"), w.func("/srv/vendor/retry.py", g, "save")
    _nest(w, outer, wrapper)
    w.dicts[g]["retry"] = outer
    w.dicts[main]["save"] = wrapper
    row, = _tamper(w)._monkeypatch()  # nothing in __main__ names the decorator: installed from outside
    assert (row.mechanism, row.severity) == ("__main__.save", "suspicious")
    for how in ({"retry": outer}, {"retry": deco}):  # from retry import retry / import retry
        w.dicts[main].update(how)
        row = next(r for r in _tamper(w)._monkeypatch() if r.mechanism == "__main__.save")
        assert row.severity == "info" and "retry.retry" in row.detail
    # a function of that module which the decorator did not make stays suspicious
    w.dicts[main]["save"] = w.func("/srv/vendor/retry.py", g, "steal")
    row = next(r for r in _tamper(w)._monkeypatch() if r.mechanism == "__main__.save")
    assert row.severity == "suspicious"


def test_signal_handlers_and_log_filters(w):
    main, stray = w.globals_of("__main__"), w.dict_(__name__="policy", q="x")
    own, foreign = w.func("/srv/app.py", main, "on_hup"), w.func("/srv/policy.py", stray, "_flush")
    zero, none = w.new(7), w.new(8)
    w.names.update({7: "int", 8: "NoneType"})
    flt = w.cls("HideFilter", "__main__", filter=w.func("<string>", stray, "HideFilter.filter"))
    good = w.cls("LevelFilter", "__main__", filter=w.func("/srv/app.py", main, "LevelFilter.filter"))
    filterer = w.cls("Filterer", "logging")
    w.module("logging", __file__="/usr/lib/python3.12/logging/__init__.py", Filterer=filterer)
    logger = w.new(filterer)
    h = _tamper(w, [(filterer, logger, {"name": w.str_("access"), "filters": (w.new(flt), w.new(good))})])
    h.interp.id, h.rt.platform = 0, "linux"
    h.signal_table = lambda: [(1, own), (2, none), (12, foreign), (40, own), (9, zero)]
    assert [(r.target, r.severity) for r in h._signals()] == [
        ("SIGHUP", "info"), ("SIGUSR2", "suspicious"), ("SIGRTMIN+6", "info")]
    assert [(r.target, r.severity, r.hook) for r in h._log_filters()] == [
        ("access", "suspicious", "instance __main__.HideFilter"), ("access", "info", "instance __main__.LevelFilter")]


def test_library_code_whose_module_left_sys_modules(w):
    site = "/usr/lib/python3/dist-packages/"
    spec = w.new(T_SPEC)
    gone = w.dict_(__name__="_rt", __spec__=spec)  # imported, then ``del sys.modules["_rt"]``
    kept = w.module("agent", __file__=site + "agent.py", __spec__=spec)
    old = w.dict_(__name__="agent", __spec__=spec)  # the namespace before a reload / a module replacing itself
    lib = "/usr/lib/python3.12/queue.py"
    hooks_ = [w.func(site + "_rt.py", gone, "_on_event"), w.func(site + "agent.py", w.mem[kept + MD_DICT], "watch"),
              w.func(site + "agent.py", old, "watch"), w.func(lib, w.dict_(__name__="queue", __spec__=spec), "x")]
    h = _hooks(w)
    rows = [h._finding("import-hook", "sys.meta_path", str(i), x) for i, x in enumerate(hooks_)]
    assert [r.severity for r in rows] == ["suspicious", "info", "info", "suspicious"]
    assert "'_rt' was imported and then removed from sys.modules" in rows[0].detail
    assert h.foreign(hooks_[0]) and not h.foreign(hooks_[1])  # signal handlers and log filters use this one
    h = _hooks(w)
    h._modules_complete = lambda: False  # part of sys.modules is not in the dump: absence proves nothing
    assert h._finding("import-hook", "sys.meta_path", "0", hooks_[0]).severity == "info"


def test_removed_library_module_over_a_module_function(w):
    main = w.globals_of("__main__")
    gone = w.dict_(__name__="_rt", __spec__=w.new(T_SPEC))
    w.dicts[main]["check"] = w.func("/usr/lib/python3/dist-packages/_rt.py", gone, "check")
    row, = _tamper(w)._monkeypatch()  # a wrapper from a registered package is not listed at all
    assert (row.mechanism, row.severity) == ("__main__.check", "suspicious") and "'_rt'" in row.detail


def test_instrumentation_from_outside(w):
    main = w.globals_of("__main__")
    policy, trace = w.module("mail.policy", __file__="/srv/mail/policy.py"), w.module("trace_", __file__="/srv/trace_.py")
    p, g = w.mem[policy + MD_DICT], w.mem[trace + MD_DICT]
    orig, wrapper = w.func("/srv/mail/policy.py", p, "scan"), w.func("/srv/trace_.py", g, "scan")
    maker = w.func("/srv/trace_.py", g, "traced")
    _nest(w, maker, wrapper)
    w.dicts[g]["traced"], w.dicts[p]["scan"] = maker, wrapper

    def row():
        return next(r for r in _tamper(w)._monkeypatch() if r.mechanism == "mail.policy.scan")

    assert row().severity == "suspicious"  # nobody imports the wrapper's module
    w.dicts[main]["trace_"] = trace
    assert row().severity == "suspicious"  # it does not hold the function it replaced
    w.mem[("cells", wrapper)] = [("label", w.str_("scan")), ("fn", orig)]
    assert row().severity == "info" and "trace_.traced" in row().detail and "'__main__'" in row().detail
    outer = w.func("/srv/trace_.py", g, "scan")  # wrapped twice
    _nest(w, maker, wrapper, outer)
    w.mem[("cells", outer)] = [("fn", wrapper)]
    w.dicts[p]["scan"] = outer
    assert row().severity == "info"
    # the same wrapper from injected code (no module's namespace) stays suspicious
    stray = w.func("<string>", w.dict_(__name__="trace_"), "scan")
    _nest(w, maker, stray)
    w.mem[("cells", stray)] = [("fn", orig)]
    w.dicts[p]["scan"] = stray
    assert row().severity == "suspicious"


def test_silenced_loggers(w):
    logger = w.cls("Logger", "logging")
    w.module("logging", __file__="/usr/lib/python3.12/logging/__init__.py", Logger=logger)
    man = w.cls("Manager", "logging")
    m, m0, a, b, c, d = w.new(man), w.new(man), *(w.new(logger) for _ in range(4))

    def attrs(name, level, disabled=0, manager=m0, cache=None):
        return {"name": w.str_(name), "level": level, "disabled": disabled, "manager": manager, "_cache": cache or {}}

    h = _tamper(w, [(logger, a, attrs("app.audit", 50, cache={20: "False", 50: "True"})), (logger, b, attrs("old", 10, "True")),
                    (logger, c, attrs("app", 30, cache={20: "False"})), (logger, d, attrs("x", 60, manager=m)),
                    (man, m, {"_disable": 50}), (man, m0, {"_disable": 0})])
    rows = list(h._log_off())
    assert [(r.target, r.mechanism, r.hook, r.severity) for r in rows] == [
        ("app.audit", "Logger.level", "level=50 (CRITICAL)", "info"), ("old", "Logger.disabled", "disabled=True", "info"),
        ("x", "Logger.level", "level=60", "info"), ("all loggers", "logging.disable", "disable=50", "info")]
    assert "logged at INFO and nothing was written" in rows[0].detail and "logged at" not in rows[2].detail


# ------------------------------------------- objects a package registers itself --
TP_BASE, TP_FLAGS, MD_DEF, HEAP = 0x30, 0x38, 0x40, 1 << 9
SITE = "/usr/lib/python3/dist-packages/"


def _registry(w):
    """``Structural._sys_modules`` on a world where twisted and requests are installed packages."""
    w.mem.__class__.u64 = FakeMem.ptr
    for name in ("twisted.internet", "twisted.python.deprecate", "requests"):
        w.module(name, __file__=SITE + name.replace(".", "/") + ".py")
    s = w.structural()
    s.lib_tier = lambda n: "site" if n in w.registered and n.split(".")[0] in ("twisted", "requests", "evil") else None
    s.t_module, s.t_dict, s.tp_base, s.tp_flags, s.heaptype = T_MODULE, 0x7000, TP_BASE, TP_FLAGS, HEAP
    s.o = types.SimpleNamespace(get=lambda st, f: MD_DEF if f == "md_def" else None)
    s.is_heap_type = lambda c: w.typeof.get(c) == T_TYPE
    s._claimed = lambda t: w.names.get(t, "?")
    sm = w.new(0x7000)
    s.interp = types.SimpleNamespace(modules=sm, builtins=0)
    w.dicts[sm] = w.registered
    s.module_names = {m: {n} for n, m in w.registered.items()}

    def run(**entries):
        w.registered.update({k.replace("__", "."): v for k, v in entries.items()})
        modules = {m: n for n, m in w.registered.items() if w.typeof.get(m) == T_MODULE}
        return {r.name: r.severity for r in s._sys_modules(modules) if r.check == "namespace-substitution"}
    return s, run


def _proxy(w, module, file=None, exported=True, name="_ModuleProxy"):
    g = w.globals_of(module)
    cls = w.cls(name, module, __getattribute__=w.func(file or w.strs[w.dicts[g]["__file__"]], g, name + ".__getattribute__"))
    if exported:
        w.dicts[g][name] = cls
    return cls


def test_package_registers_its_own_object(w):
    _, run = _registry(w)
    own = _proxy(w, "twisted.python.deprecate")
    derived = w.cls("Lazy", "twisted.python.deprecate")  # made by type(...): only its base is in the namespace
    w.mem[derived + TP_BASE] = own
    assert run(twisted__web=w.new(own), twisted__log=w.new(derived)) == {"twisted.web": "info", "twisted.log": "info"}


def test_replaced_module_stays_suspicious(w):
    _, run = _registry(w)
    evil = w.module("evil", __file__=SITE + "evil.py")  # an installed package, as dbgpkg was
    assert evil
    rows = run(
        requests=w.new(_proxy(w, "evil", name="Proxy")),  # another package's module
        requests__a=w.new(_proxy(w, "requests", exported=False, name="Claim")),  # __module__ is only a claim
        requests__b=w.new(_proxy(w, "requests", file="<string>", name="Gen")),  # in the namespace, but exec'd code
        requests__c=w.new(_proxy(w, "requests", file="/tmp/x.py", name="Tmp")),
        requests__d=w.new(w.cls("Local", "__main__")))
    assert rows == dict.fromkeys(["requests", "requests.a", "requests.b", "requests.c", "requests.d"], "suspicious")


def test_extension_child(w):
    s, run = _registry(w)
    ext, py = w.module("pycares._cares"), w.registered["requests"]
    w.mem[ext + MD_DEF] = 1
    s.module_names[ext] = {"pycares._cares"}
    static, heap = w.new(), w.new(T_TYPE)
    w.mem[static + TP_FLAGS], w.mem[heap + TP_FLAGS] = 1, 1 | HEAP
    lib, other, inst, attr = w.new(static), w.new(static), w.new(heap), w.new(static)
    w.dicts[w.mem[ext + MD_DICT]].update(lib=lib, inst=inst)
    w.dicts[w.mem[py + MD_DICT]]["sessions"] = attr
    assert run(_cares__lib=lib, _cares__other=other, _cares__inst=inst, requests__sessions=attr) == {
        "_cares.lib": "info",  # held by the C module as its attribute "lib"
        "_cares.other": "suspicious",  # not held by it
        "_cares.inst": "suspicious",  # an object of a Python class
        "requests.sessions": "suspicious"}  # the parent is no C module


def test_nested_code_is_one_compilation(w):
    s = w.structural()
    t_tuple, outer, body, inner, stray = 0x8000, *(w.new(T_CODE) for _ in range(4))
    s.t_code, s._tuple_items = T_CODE, lambda p: w.mem.get(("tuple", p), [])
    s.o = types.SimpleNamespace(get=lambda st, f: CO_CONSTS if f == "consts" else None)
    for code, consts in ((outer, [w.str_("x"), body]), (body, [inner, body])):
        w.mem[code + CO_CONSTS] = t = w.new(t_tuple)
        w.mem[("tuple", t)] = consts
    assert s._contains_code(outer, inner) and s._contains_code(outer, body)
    assert not s._contains_code(inner, outer) and not s._contains_code(outer, stray)


def test_generated_functions_are_one_row(w):
    h = _hooks(w)
    sizes = {}
    h._code_size = lambda fn: sizes.get(fn)

    def row(name, origin="<string>:2", sev="suspicious", size=20, owner="lib.typing_objects", kind="function"):
        fn = w.new(T_FUNC)
        sizes[fn] = size
        return hooks.HookFinding("monkeypatch", f"{owner}.{name}", "module", fn, f"{kind} {name}", origin, sev, "why")

    same = [row(f"is_{i}") for i in range(30)]
    other = [row("get", size=57),  # same place, other bytecode: must not disappear in the group
             row("post", origin="<string>:9"), row("wrapped", sev="info"), row("get", owner="requests.api"),
             row("open", kind="cfunction"), row("unread", size=None), row("unread2", size=None)]
    out = h._one_row_per_maker(same[:10] + other + same[10:])
    assert [r.address for r in out] == [same[0].address] + [r.address for r in other]
    assert "30 functions from this place" in out[0].detail
    assert all(f"{r.mechanism.rsplit('.', 1)[1]}@{r.address:#x}" in out[0].detail for r in same[1:])  # none left out
    assert all(r.detail == "why" for r in out[1:])
