# -*- coding: utf-8 -*-
"""把 github_direct.py 打成单文件绿色 exe。

用法:  python build_exe.py

版本号只有一个来源: github_direct.py 里的 APP_VERSION。
产物名固定就是 FoxPath.exe(见下面 main() 里的 name) —— 2026-09-22 定的规矩:
文件名不带版本号, 版本号写进 exe 的资源属性(鼠标悬停、或右键-属性-详细信息才看得到)。
文件名只用 ASCII: 中文名在上传到 GitHub 时会被破坏
(实测 狐径-v1.0.0.exe 传上去变成了 -v1.0.0.exe)。
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'github_direct.py')
# 全机唯一一份「统一上报入口」所在目录（上报接入.py / 错误上报.py 都在这里，不在本仓库）
TOOLS_DIR = r'F:\AgentWorkspace\tools'
# 2026-12-02: 入口换启动壳，主程序改为随包数据（详见 app.py 顶部说明）
APP = os.path.join(HERE, 'app.py')
ICO = os.path.join(HERE, 'app.ico')


VERSION_TEMPLATE = """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=%(vts)s,
    prodvers=%(vts)s,
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'HaiFeng (kele551)'),
        StringStruct('FileDescription', 'FoxPath'),
        StringStruct('FileVersion', '%(ver)s'),
        StringStruct('InternalName', 'FoxPath'),
        StringStruct('LegalCopyright', 'Copyright (C) 2026 HaiFeng (kele551)'),
        StringStruct('OriginalFilename', 'FoxPath.exe'),
        StringStruct('ProductName', 'FoxPath'),
        StringStruct('ProductVersion', '%(ver)s'),
        StringStruct('Comments', 'github.com/kele551/FoxPath')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)"""

def read_version():
    """版本号以 github_direct.py 的 APP_VERSION 为唯一来源, 免得两处各写各的。"""
    with open(SRC, 'r', encoding='utf-8') as f:
        m = re.search(r"^APP_VERSION\s*=\s*['\"]([^'\"]+)['\"]", f.read(), re.M)
    if not m:
        raise SystemExit('github_direct.py 里找不到 APP_VERSION, 没法确定版本号')
    return m.group(1)


def ver_tuple(ver):
    """把版本号解析成 exe 资源要的 4 段数字。

    不能直接 re.findall(r'\\d+', ver):  '1.0.6-beta1' 会被抓成 [1, 0, 6, 1]
    -> 写成 1.0.6.1, 把 -beta1 的序号当成了第四段版本号。
    现在先砍掉 -beta1 / +build 这类后缀, 再取前四段数字。
    """
    core = re.split(r'[-+]', ver, 1)[0]
    n = [int(x) for x in re.findall(r'\d+', core)][:4]
    if not n:
        raise SystemExit('版本号里没有数字, 没法写进 exe 资源: %r' % ver)
    return tuple((n + [0, 0, 0, 0])[:4])


def hidden_imports(path):
    """主程序不再当入口，PyInstaller 静态分析看不到它的 import，按 AST 补 --hidden-import。"""
    import ast
    tree = ast.parse(open(path, 'r', encoding='utf-8').read())
    names, seen, out = [], set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                names.append(node.module)
                # from ctypes import wintypes 这种，真正要的是子模块 ctypes.wintypes
                names += [node.module + '.' + a.name for a in node.names if a.name != '*']
    for n in names:
        if n and n not in seen and not n.startswith('.'):
            seen.add(n)
            out.append(n)
    return out


def main():
    for p in (SRC, APP, ICO):
        if not os.path.isfile(p):
            raise SystemExit('缺文件, 没法打包: ' + p)

    ver = read_version()
    # 2026-09-22 用户要求: 文件名不带版本号(鼠标悬停/属性里看版本), 所以产物固定叫 FoxPath.exe
    name = 'FoxPath'
    _dbg = bool(os.environ.get('FOXPATH_BUILD_CONSOLE'))   # 临时诊断用：控制台版
    # 把版本信息写进 exe 的资源, 悬停与"属性-详细信息"才看得到
    _bd = os.path.join(HERE, 'build')
    os.makedirs(_bd, exist_ok=True)
    verfile = os.path.join(_bd, 'version_info.txt')
    _n = ver_tuple(ver)                  # 已经补齐到 4 段数字
    with open(verfile, 'w', encoding='utf-8') as _f:
        _f.write(VERSION_TEMPLATE % {'ver': ver, 'vts': tuple(_n)})
    print('版本号: %s   产物: %s.exe (版本号写进 exe 资源, 文件名不带版本)' % (ver, name))

    target = os.path.join(HERE, name + '.exe')
    # 覆盖已存在的 exe 在受限环境里会被安全策略拦(删不动在用的文件),
    # 先把它挪开再说。
    if os.path.isfile(target):
        try:
            os.replace(target, target + '.old')
            print('已把旧 exe 挪到 %s.old' % name)
        except Exception as e:
            print('旧 exe 挪不动(%s), 继续尝试直接覆盖' % e)

    cmd = [
        sys.executable, '-m', 'PyInstaller',
        '--onefile',
        '--console' if _dbg else '--noconsole',
        # 不加 --clean: 它会批量清缓存触发安全拦截。不 clean 也能正确增量构建。
        '--noconfirm',
        # 2026-12-01: 中文模块名 错误上报 / 运行日志，显式编进 PYZ，frozen 下 import 才成功
        '--hidden-import', '错误上报',
        '--hidden-import', '运行日志',
        # 2026-12-21: app.py 的入口调的是 上报接入.setup(...)，这个模块在全机唯一的
        # F:\AgentWorkspace\tools 里，不在本仓库。原来只编了 错误上报，frozen 下
        # `import 上报接入` 直接 ImportError 被 except 吞掉 —— 包能跑，但上报一条都没有。
        '--paths', TOOLS_DIR,
        '--hidden-import', '上报接入',
        '--name', name,
        '--distpath', HERE,
        '--workpath', os.path.join(HERE, 'build'),
        '--specpath', os.path.join(HERE, 'build'),
        '--version-file', verfile,
        '--icon', ICO,
        # 主程序作为数据进包：exe 同级同名文件才能顶替它（热更的前提）
        '--add-data', SRC + os.pathsep + '.',
        '--hidden-import', 'hotpatch_foxpath',
    ]
    for _h in hidden_imports(SRC):
        cmd += ['--hidden-import', _h]
    cmd.append(APP)
    print('打包命令:', ' '.join(cmd))
    r = subprocess.run(cmd, cwd=HERE)
    if r.returncode != 0:
        print('打包失败, 退出码', r.returncode)
        return r.returncode

    exe = target
    if _dbg:
        exe = os.path.join(HERE, name + '.exe')
    if not os.path.isfile(exe):
        print('打包完成但没找到产物:', exe)
        return 1
    print('完成: %s  %d bytes' % (exe, os.path.getsize(exe)))
    print('发布时请用这个 ASCII 文件名; 中文名在 GitHub 上会被破坏。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
