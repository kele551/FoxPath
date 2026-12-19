# -*- coding: utf-8 -*-
"""启动壳：先装热更补丁，再按文件加载主程序 github_direct.py。

2026-12-02：exe 入口改成本文件，主程序改为"随包数据"，
启动时优先加载 exe 同级目录里的那份（补丁可替换），没有再回落到包内。
"""

try:
    import sys as _sys, pathlib as _pl
    _sys.path.insert(0, str(_pl.Path(r"F:\\AgentWorkspace\\tools")))
    import 上报接入 as _rp
    _rp.setup("foxpath", base=str(_pl.Path(__file__).resolve().parent))
except Exception:
    pass
import importlib.util
import os
import sys

MAIN_NAME = "github_direct.py"
MOD_NAME = "foxpath_main"


def _exe_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE = _exe_dir()
if BASE not in sys.path:
    sys.path.insert(0, BASE)

patcher = None
try:
    import hotpatch_foxpath as _patcher
    _patcher.boot()
    patcher = _patcher
except Exception:                       # noqa: BLE001
    patcher = None


def _candidates():
    yield os.path.join(BASE, MAIN_NAME)
    mei = getattr(sys, "_MEIPASS", None)
    if mei:
        yield os.path.join(mei, MAIN_NAME)


def _load_main():
    for path in _candidates():
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(MOD_NAME, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[MOD_NAME] = mod
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError("找不到主程序文件：%s" % MAIN_NAME)


main_mod = _load_main()

if patcher is not None:
    try:
        patcher.set_app_version(str(getattr(main_mod, "APP_VERSION", "") or ""))
    except Exception:                   # noqa: BLE001
        pass

main_mod.main()
