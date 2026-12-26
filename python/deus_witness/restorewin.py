r"""Putting files back into a NEW folder on Windows (`deus-witness deleted --restore`): what deletedtext.py does with folders opened one from another (dir_fd, O_NOFOLLOW),
which Windows does not have.

  a folder    is opened with no right for others to delete or rename it while it is open (no FILE_SHARE_DELETE), and as itself, not as what a link leads to
              (FILE_FLAG_OPEN_REPARSE_POINT); a link, a junction or any other reparse point is refused. Every folder from the new one down to the file stays open
              until the file is written, so none of them can be changed for a junction in between.
  a file      is made new or not at all (CREATE_NEW), also when a link of that name is there: Windows would follow a link that leads nowhere, the same flag forbids it.
  a name      goes as `\\?\C:\...`: longer than 260 signs too, and `NUL` or `a.` are never read as something else. deletedtext.safe_parts() changes such names anyway:
              no other program could open or delete them.
  rights      the new folder is open to this user, the system and the administrators, to nobody else (what os.mkdir(0o700) of a new Python does); PRIVATE says if the disk keeps rights.

The four functions that touch the disk are together in Disk: the tests put another one in its place. Stdlib only."""
from __future__ import annotations

import errno
import os
import re

RESERVED = re.compile(r"(?i)^(?:con|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]|conin\$|conout\$|clock\$)\s*(?:\.|$)")
PRIVATE = [True]
READY = [True]                                          # may `--restore` write on Windows? False: it says that it does not, and names the way by hand


def name(p):
    """One folder or file name that Windows takes and every program can open: `a:b` would be a hidden stream, `a.` loses its point, NUL is a device"""
    p = re.sub(r'[<>:"/\\|?*]', "_", p)
    p = re.sub(r"[. ]+$", lambda m: "_" * len(m.group(0)), p)
    return "_" + p if RESERVED.match(p) else p


def bad_folder(path):
    """A folder a person named that is no plain folder: a device, a stream, a name no program can open"""
    return path.startswith("\\\\.\\") or any(name(x) != x for x in re.split(r"[\\/]", re.sub(r"^(?:\\\\\?\\)?(?:UNC\\)?(?:[A-Za-z]:|\\\\)?", "", path)) if x not in ("", ".", ".."))


def long(path):
    if path.startswith("\\\\?\\"):
        return path
    return "\\\\?\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\\\?\\" + path


class Disk:
    """kernel32, by its documentation"""
    _K = None

    @classmethod
    def k(cls):
        if cls._K is None:
            import ctypes
            from ctypes import wintypes as w
            k, a = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
            k.CreateFileW.argtypes, k.CreateFileW.restype = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE], w.HANDLE
            k.CreateDirectoryW.argtypes, k.CreateDirectoryW.restype = [w.LPCWSTR, w.LPVOID], w.BOOL
            k.GetFileAttributesW.argtypes, k.GetFileAttributesW.restype = [w.LPCWSTR], w.DWORD
            k.CloseHandle.argtypes, k.LocalFree.argtypes = [w.HANDLE], [w.HLOCAL]
            k.GetFileInformationByHandle.argtypes, k.GetFileInformationByHandle.restype = [w.HANDLE, w.LPVOID], w.BOOL
            k.GetVolumeInformationByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.LPDWORD, w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD]
            k.GetVolumeInformationByHandleW.restype = w.BOOL
            a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(w.LPVOID), w.LPVOID]
            a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
            cls._K = ctypes, w, k, a
        return cls._K

    @classmethod
    def fail(cls):
        ctypes = cls.k()[0]
        code = ctypes.get_last_error()
        if code in (39, 112):                            # the disk is full
            raise OSError(errno.ENOSPC, "no room")
        if code == 19:                                   # it cannot be written
            raise OSError(errno.EROFS, "read only")
        raise ctypes.WinError(code)

    @classmethod
    def make_private(cls, path):
        """A new folder for this user, the system and the administrators"""
        ctypes, w, k, a = cls.k()

        class Rights(ctypes.Structure):
            _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", w.LPVOID), ("bInheritHandle", w.BOOL)]
        text = w.LPVOID()
        if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", 1, ctypes.byref(text), None):
            cls.fail()
        try:
            if not k.CreateDirectoryW(long(path), ctypes.byref(Rights(ctypes.sizeof(Rights), text, False))):
                cls.fail()
        finally:
            k.LocalFree(text)
        h = cls.open_dir(path)
        try:
            flags = w.DWORD()
            PRIVATE[0] = bool(k.GetVolumeInformationByHandleW(h, None, 0, None, None, ctypes.byref(flags), None, 0) and flags.value & 0x8)      # FILE_PERSISTENT_ACLS
        finally:
            cls.close(h)

    @classmethod
    def make_dir(cls, path):
        if not cls.k()[2].CreateDirectoryW(long(path), None):
            cls.fail()

    @classmethod
    def open_dir(cls, path):
        """-> a handle that keeps the folder where it is; NotADirectoryError for a file, a link, a junction"""
        ctypes, w, k, _ = cls.k()
        h = k.CreateFileW(long(path), 0x1 | 0x80, 0x1 | 0x2, None, 3, 0x02000000 | 0x00200000, None)      # list, read attributes; share read and write, not delete; OPEN_EXISTING
        if h is None or h == w.HANDLE(-1).value:
            cls.fail()
        info = (w.DWORD * 13)()                          # BY_HANDLE_FILE_INFORMATION: 52 bytes, the attributes first
        ok = k.GetFileInformationByHandle(h, ctypes.byref(info))
        if not ok or not info[0] & 0x10 or info[0] & 0x400:
            k.CloseHandle(h)
            raise NotADirectoryError(errno.ENOTDIR, "not a plain folder")
        return h

    @classmethod
    def close(cls, h):
        cls.k()[2].CloseHandle(h)

    @classmethod
    def new_file(cls, path):
        """-> a descriptor of a file that was not there"""
        import msvcrt
        _, w, k, _ = cls.k()
        h = k.CreateFileW(long(path), 0x40000000, 0x1, None, 1, 0x80 | 0x00200000, None)      # write; others may read; CREATE_NEW
        if h is None or h == w.HANDLE(-1).value:
            cls.fail()
        return msvcrt.open_osfhandle(h, os.O_BINARY | os.O_NOINHERIT)

    @classmethod
    def there(cls, path):
        """Does the name exist, whatever it is"""
        return cls.k()[2].GetFileAttributesW(long(path)) != 0xFFFFFFFF

    @staticmethod
    def remove(path):
        os.unlink(long(path))


def new_folder(path):
    if bad_folder(path):
        raise OSError(errno.EINVAL, "name")
    Disk.make_private(path)


def write_new(root, parts, pieces):
    """-> the parts it was written under, or None when no free name was found. pieces: what gives the bytes."""
    held, at, done = [], root, []
    try:
        held.append(Disk.open_dir(root))
        for p in parts[:-1]:
            there = p
            for n in range(2, 100):
                down = at + "\\" + there
                try:
                    Disk.make_dir(down)
                except FileExistsError:
                    pass
                try:
                    held.append(Disk.open_dir(down))
                    break
                except NotADirectoryError:               # a file of that name was put back before, or a link was put there
                    there = "%s (%d)" % (p, n)
            else:
                return None
            at = down
            done.append(there)
        stem, dot, end = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        for n in range(1, 1000):
            there = parts[-1] if n == 1 else "%s (%d)%s%s" % (stem, n, dot, end)
            try:
                fd = Disk.new_file(at + "\\" + there)
            except FileExistsError:
                continue
            except PermissionError:                      # what Windows says of a folder that has this name already
                if Disk.there(at + "\\" + there):
                    continue
                raise
            whole = False
            try:
                with os.fdopen(fd, "wb") as fh:
                    for piece in pieces():
                        fh.write(piece)
                whole = True
            finally:                                     # also after Ctrl-C: half a file must not pass for a file
                if not whole:
                    Disk.remove(at + "\\" + there)
            return done + [there]
        return None
    finally:
        for h in reversed(held):
            Disk.close(h)
