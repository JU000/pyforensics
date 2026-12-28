/* Benign native part of scenarios/hooks_target.py (python.hooks PoC).
 *
 * Built in the guest without Python headers; interpreter symbols are looked up at run
 * time with dlsym so the same .so loads on 3.8 (which lacks the eval-frame setter):
 *     cc -shared -fPIC -O2 -o /tmp/libpyfpoc.so hooks_native.c -ldl
 *
 *   pyf_install_eval(): PEP 523 frame-evaluation hook that only forwards to
 *                       _PyEval_EvalFrameDefault (3.9+ signature: tstate, frame, throwflag).
 *                       Returns -1 when the interpreter has no public setter (3.8).
 *   pyf_install_audit(): C audit hook on the runtime chain; returns 0 for every event
 */
#define _GNU_SOURCE
#include <dlfcn.h>

typedef void *(*eval_fn)(void *, void *, int);
typedef int (*audit_fn)(const char *, void *, void *);

static eval_fn default_eval;
static unsigned long pyf_frames;

void *pyf_eval_frame(void *tstate, void *frame, int throwflag) {
    pyf_frames++;
    return default_eval(tstate, frame, throwflag);
}

int pyf_audit_hook(const char *event, void *args, void *user) {
    (void)event; (void)args; (void)user;
    return 0;
}

int pyf_install_eval(void) {
    void *(*get_interp)(void) = (void *(*)(void))dlsym(RTLD_DEFAULT, "PyInterpreterState_Get");
    void (*set_eval)(void *, eval_fn) = (void (*)(void *, eval_fn))dlsym(RTLD_DEFAULT, "_PyInterpreterState_SetEvalFrameFunc");
    default_eval = (eval_fn)dlsym(RTLD_DEFAULT, "_PyEval_EvalFrameDefault");
    if (!get_interp || !set_eval || !default_eval)
        return -1;
    set_eval(get_interp(), pyf_eval_frame);
    return 0;
}

int pyf_install_audit(void) {
    int (*add)(audit_fn, void *) = (int (*)(audit_fn, void *))dlsym(RTLD_DEFAULT, "PySys_AddAuditHook");
    return add ? add(pyf_audit_hook, (void *)0x5059465f504f43UL) : -1;
}
