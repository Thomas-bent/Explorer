#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <shobjidl.h>
#include <wingdi.h>
#include <wincodec.h>
#include <ole2.h>
#include <winhttp.h>

// Windows FILETIME epoch (1601-01-01) to Unix epoch (1970-01-01) in 100ns ticks.
#define EXPLORER_FILETIME_TO_UNIX_EPOCH 116444736000000000ULL
#define EXPLORER_TICKS_PER_SEC 10000000ULL

static void write_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    }
}

static int64_t filetime_to_unix_s(FILETIME ft) {
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    if (ticks < EXPLORER_FILETIME_TO_UNIX_EPOCH) {
        return 0;
    }
    return (int64_t)((ticks - EXPLORER_FILETIME_TO_UNIX_EPOCH) / EXPLORER_TICKS_PER_SEC);
}

// Converts UTF-8 slice into a freshly NUL-terminated UTF-16 buffer.
// Caller frees the returned buffer with free(). Returns NULL on error.
static wchar_t *utf8_to_wide_alloc(const uint8_t *src, size_t len, size_t extra_chars) {
    int needed = 0;
    if (len > 0) {
        needed = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, NULL, 0);
        if (needed <= 0) {
            return NULL;
        }
    }
    size_t total = (size_t)needed + extra_chars + 1;
    wchar_t *buf = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (!buf) {
        return NULL;
    }
    if (len > 0) {
        int written = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, buf, needed);
        if (written <= 0) {
            free(buf);
            return NULL;
        }
    }
    buf[needed] = L'\0';
    return buf;
}

static int wide_to_utf8(const wchar_t *src, int src_len, uint8_t *dst, int dst_cap) {
    if (!src || src_len == 0) {
        return 0;
    }
    return WideCharToMultiByte(CP_UTF8, 0, src, src_len, (char *)dst, dst_cap, NULL, NULL);
}

// Returns 1 if path exists (file or directory), 0 otherwise.
int32_t explorer_win_dir_exists(const uint8_t *path_utf8, size_t path_len) {
    if (!path_utf8 || path_len == 0) {
        return 0;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 0;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    DWORD attrs = GetFileAttributesW(wpath);
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return 0;
    }
    return (attrs & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
}

// Lists directory entries into a packed little-endian buffer:
//   [u32 name_len][u32 flags][u64 size_bytes][i64 modified_unix_s][name_utf8...]
//   flags: bit 0 = is_dir, bit 1 = is_hidden, bit 2 = is_system
// Return codes:
//   0 = ok (*out_len and *out_count set, *out_err = 0)
//   1 = OS error (*out_err = GetLastError())
//   2 = buffer too small (*out_len = required bytes)
int32_t explorer_win_list_dir(
    const uint8_t *path_utf8,
    size_t path_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len,
    uint32_t *out_count,
    uint32_t *out_err
) {
    if (out_len) *out_len = 0;
    if (out_count) *out_count = 0;
    if (out_err) *out_err = 0;

    if (!path_utf8 || path_len == 0) {
        if (out_err) *out_err = ERROR_PATH_NOT_FOUND;
        return 1;
    }

    // Reserve space for optional trailing backslash plus "*\0".
    wchar_t *pattern = utf8_to_wide_alloc(path_utf8, path_len, 2);
    if (!pattern) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    size_t wlen = wcslen(pattern);
    if (wlen > 0 && pattern[wlen - 1] != L'\\' && pattern[wlen - 1] != L'/') {
        pattern[wlen++] = L'\\';
    }
    pattern[wlen++] = L'*';
    pattern[wlen] = L'\0';

    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(
        pattern,
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        NULL,
        FIND_FIRST_EX_LARGE_FETCH
    );
    DWORD first_err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    free(pattern);

    if (h == INVALID_HANDLE_VALUE) {
        SetThreadErrorMode(old_mode, NULL);
        // Empty directories can report ERROR_FILE_NOT_FOUND.
        if (first_err == ERROR_FILE_NOT_FOUND) {
            return 0;
        }
        if (out_err) *out_err = first_err;
        return 1;
    }

    size_t pos = 0;
    uint32_t count = 0;
    int overflow = 0;
    uint8_t name_stack[1024];

    do {
        const wchar_t *name = fd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }

        int nchars = (int)wcslen(name);
        int name_bytes = wide_to_utf8(name, nchars, NULL, 0);
        if (name_bytes < 0) {
            continue;
        }
        size_t rec_size = 24u + (size_t)name_bytes;
        if (pos + rec_size > out_cap || !out_buf) {
            overflow = 1;
            pos += rec_size;
            count++;
            continue;
        }

        uint8_t *name_ptr = name_stack;
        uint8_t *name_heap = NULL;
        if ((size_t)name_bytes > sizeof(name_stack)) {
            name_heap = (uint8_t *)malloc((size_t)name_bytes);
            if (!name_heap) {
                FindClose(h);
                SetThreadErrorMode(old_mode, NULL);
                if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
                return 1;
            }
            name_ptr = name_heap;
        }
        if (name_bytes > 0) {
            wide_to_utf8(name, nchars, name_ptr, name_bytes);
        }

        uint32_t flags = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) flags |= 1u;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) flags |= 2u;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) flags |= 4u;

        uint64_t size = 0;
        if (!(flags & 1u)) {
            size = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
        }
        int64_t mod_s = filetime_to_unix_s(fd.ftLastWriteTime);

        write_u32_le(out_buf + pos, (uint32_t)name_bytes);
        write_u32_le(out_buf + pos + 4, flags);
        write_u64_le(out_buf + pos + 8, size);
        write_u64_le(out_buf + pos + 16, (uint64_t)mod_s);
        if (name_bytes > 0) {
            memcpy(out_buf + pos + 24, name_ptr, (size_t)name_bytes);
        }
        if (name_heap) {
            free(name_heap);
        }
        pos += rec_size;
        count++;
    } while (FindNextFileW(h, &fd));

    FindClose(h);
    SetThreadErrorMode(old_mode, NULL);

    if (out_len) *out_len = (uint64_t)pos;
    if (out_count) *out_count = count;
    return overflow ? 2 : 0;
}

// Lists ready logical drives into a packed little-endian buffer:
//   [u32 root_len][u32 label_len][u64 free_bytes][u64 total_bytes][root_utf8...][label_utf8...]
// Skips unready drives without showing Windows modal dialogs.
int32_t explorer_win_list_drives(
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len,
    uint32_t *out_count
) {
    if (out_len) *out_len = 0;
    if (out_count) *out_count = 0;

    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    DWORD mask = GetLogicalDrives();
    size_t pos = 0;
    uint32_t count = 0;
    int overflow = 0;

    for (int i = 0; i < 26; i++) {
        if (!(mask & (1u << i))) {
            continue;
        }
        wchar_t root_w[4] = { (wchar_t)(L'A' + i), L':', L'\\', L'\0' };
        UINT dtype = GetDriveTypeW(root_w);
        if (dtype == DRIVE_UNKNOWN || dtype == DRIVE_NO_ROOT_DIR) {
            continue;
        }

        ULARGE_INTEGER free_avail;
        ULARGE_INTEGER total_bytes;
        ULARGE_INTEGER total_free;
        free_avail.QuadPart = 0;
        total_bytes.QuadPart = 0;
        total_free.QuadPart = 0;
        if (!GetDiskFreeSpaceExW(root_w, &free_avail, &total_bytes, &total_free)) {
            continue;
        }

        wchar_t label_w[MAX_PATH + 1];
        label_w[0] = L'\0';
        GetVolumeInformationW(root_w, label_w, MAX_PATH, NULL, NULL, NULL, NULL, 0);

        uint8_t root_u8[8];
        int root_bytes = wide_to_utf8(root_w, 3, root_u8, (int)sizeof(root_u8));
        if (root_bytes <= 0) {
            continue;
        }

        int label_chars = (int)wcslen(label_w);
        uint8_t label_u8[512];
        int label_bytes = 0;
        if (label_chars > 0) {
            label_bytes = wide_to_utf8(label_w, label_chars, label_u8, (int)sizeof(label_u8));
            if (label_bytes < 0) {
                label_bytes = 0;
            }
        }

        size_t rec_size = 24u + (size_t)root_bytes + (size_t)label_bytes;
        if (pos + rec_size > out_cap || !out_buf) {
            overflow = 1;
            pos += rec_size;
            count++;
            continue;
        }

        write_u32_le(out_buf + pos, (uint32_t)root_bytes);
        write_u32_le(out_buf + pos + 4, (uint32_t)label_bytes);
        write_u64_le(out_buf + pos + 8, (uint64_t)free_avail.QuadPart);
        write_u64_le(out_buf + pos + 16, (uint64_t)total_bytes.QuadPart);
        memcpy(out_buf + pos + 24, root_u8, (size_t)root_bytes);
        if (label_bytes > 0) {
            memcpy(out_buf + pos + 24 + root_bytes, label_u8, (size_t)label_bytes);
        }
        pos += rec_size;
        count++;
    }

    SetThreadErrorMode(old_mode, NULL);
    if (out_len) *out_len = (uint64_t)pos;
    if (out_count) *out_count = count;
    return overflow ? 2 : 0;
}

// Reads a Windows environment variable as UTF-8.
// Return codes: 0 = ok, 1 = not found, 2 = buffer too small (*out_len = required).
int32_t explorer_win_get_env(
    const uint8_t *name_utf8,
    size_t name_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!name_utf8 || name_len == 0) {
        return 1;
    }
    wchar_t *wname = utf8_to_wide_alloc(name_utf8, name_len, 0);
    if (!wname) {
        return 1;
    }
    DWORD needed = GetEnvironmentVariableW(wname, NULL, 0);
    if (needed == 0) {
        free(wname);
        return 1;
    }
    wchar_t *wval = (wchar_t *)malloc(((size_t)needed + 1u) * sizeof(wchar_t));
    if (!wval) {
        free(wname);
        return 1;
    }
    DWORD got = GetEnvironmentVariableW(wname, wval, needed + 1u);
    free(wname);
    if (got == 0) {
        free(wval);
        return 1;
    }
    int utf8_len = wide_to_utf8(wval, (int)got, NULL, 0);
    if (utf8_len < 0) {
        free(wval);
        return 1;
    }
    if (out_len) *out_len = (uint64_t)utf8_len;
    if ((size_t)utf8_len > out_cap || !out_buf) {
        free(wval);
        return 2;
    }
    if (utf8_len > 0) {
        wide_to_utf8(wval, (int)got, out_buf, utf8_len);
    }
    free(wval);
    return 0;
}

static uint32_t read_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0])
        | ((uint32_t)src[1] << 8)
        | ((uint32_t)src[2] << 16)
        | ((uint32_t)src[3] << 24);
}

static int is_descendant_or_same_w(const wchar_t *src, const wchar_t *dst) {
    size_t slen = wcslen(src);
    while (slen > 3 && src[slen - 1] == L'\\') {
        slen--;
    }
    size_t dlen = wcslen(dst);
    if (dlen < slen) {
        return 0;
    }
    if (_wcsnicmp(src, dst, slen) != 0) {
        return 0;
    }
    return dlen == slen || dst[slen] == L'\\';
}

static wchar_t *join_wide_alloc(const wchar_t *dir, const wchar_t *name) {
    size_t dlen = wcslen(dir);
    size_t nlen = wcslen(name);
    int need_sep = (dlen > 0 && dir[dlen - 1] != L'\\' && dir[dlen - 1] != L'/') ? 1 : 0;
    wchar_t *out = (wchar_t *)malloc((dlen + (size_t)need_sep + nlen + 1u) * sizeof(wchar_t));
    if (!out) {
        return NULL;
    }
    memcpy(out, dir, dlen * sizeof(wchar_t));
    size_t pos = dlen;
    if (need_sep) {
        out[pos++] = L'\\';
    }
    memcpy(out + pos, name, nlen * sizeof(wchar_t));
    out[pos + nlen] = L'\0';
    return out;
}

static int32_t copy_entry_recursive_w(const wchar_t *src, const wchar_t *dst, DWORD *out_err) {
    DWORD attrs = GetFileAttributesW(src);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        *out_err = GetLastError();
        return 1;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        if (!CopyFileW(src, dst, TRUE)) {
            *out_err = GetLastError();
            return 1;
        }
        return 0;
    }
    if (is_descendant_or_same_w(src, dst)) {
        *out_err = ERROR_INVALID_PARAMETER;
        return 1;
    }
    if (!CreateDirectoryW(dst, NULL)) {
        *out_err = GetLastError();
        return 1;
    }
    wchar_t *pattern = join_wide_alloc(src, L"*");
    if (!pattern) {
        *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(
        pattern,
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        NULL,
        FIND_FIRST_EX_LARGE_FETCH
    );
    DWORD first_err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) {
        if (first_err == ERROR_FILE_NOT_FOUND) {
            return 0;
        }
        *out_err = first_err;
        return 1;
    }
    int32_t status = 0;
    do {
        const wchar_t *name = fd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        wchar_t *child_src = join_wide_alloc(src, name);
        wchar_t *child_dst = join_wide_alloc(dst, name);
        if (!child_src || !child_dst) {
            free(child_src);
            free(child_dst);
            *out_err = ERROR_NOT_ENOUGH_MEMORY;
            status = 1;
            break;
        }
        status = copy_entry_recursive_w(child_src, child_dst, out_err);
        free(child_src);
        free(child_dst);
        if (status != 0) {
            break;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return status;
}

static int32_t delete_recursive_w(const wchar_t *wpath, DWORD *out_err) {
    DWORD attrs = GetFileAttributesW(wpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        *out_err = GetLastError();
        return 1;
    }
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(wpath, attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        BOOL ok = (attrs & FILE_ATTRIBUTE_DIRECTORY) ? RemoveDirectoryW(wpath) : DeleteFileW(wpath);
        if (!ok) {
            *out_err = GetLastError();
            return 1;
        }
        return 0;
    }
    wchar_t *pattern = join_wide_alloc(wpath, L"*");
    if (!pattern) {
        *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(
        pattern,
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        NULL,
        FIND_FIRST_EX_LARGE_FETCH
    );
    DWORD first_err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    free(pattern);
    if (h != INVALID_HANDLE_VALUE) {
        int32_t status = 0;
        do {
            const wchar_t *name = fd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            wchar_t *child = join_wide_alloc(wpath, name);
            if (!child) {
                *out_err = ERROR_NOT_ENOUGH_MEMORY;
                status = 1;
                break;
            }
            status = delete_recursive_w(child, out_err);
            free(child);
            if (status != 0) {
                break;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (status != 0) {
            return status;
        }
    } else if (first_err != ERROR_FILE_NOT_FOUND) {
        *out_err = first_err;
        return 1;
    }
    if (!RemoveDirectoryW(wpath)) {
        *out_err = GetLastError();
        return 1;
    }
    return 0;
}

int32_t explorer_win_create_dir(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    BOOL ok = CreateDirectoryW(wpath, NULL);
    DWORD err = ok ? 0 : GetLastError();
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);
    if (!ok && out_err) *out_err = err;
    return ok ? 0 : 1;
}

int32_t explorer_win_create_file(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        if (out_err) *out_err = err;
        return 1;
    }
    return 0;
}

int32_t explorer_win_rename(
    const uint8_t *from_utf8,
    size_t from_len,
    const uint8_t *to_utf8,
    size_t to_len,
    uint32_t *out_err
) {
    if (out_err) *out_err = 0;
    wchar_t *wfrom = utf8_to_wide_alloc(from_utf8, from_len, 0);
    wchar_t *wto = utf8_to_wide_alloc(to_utf8, to_len, 0);
    if (!wfrom || !wto) {
        free(wfrom);
        free(wto);
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    BOOL ok = MoveFileExW(wfrom, wto, MOVEFILE_WRITE_THROUGH);
    DWORD err = ok ? 0 : GetLastError();
    SetThreadErrorMode(old_mode, NULL);
    free(wfrom);
    free(wto);
    if (!ok && out_err) *out_err = err;
    return ok ? 0 : 1;
}

int32_t explorer_win_copy_entry(
    const uint8_t *from_utf8,
    size_t from_len,
    const uint8_t *to_utf8,
    size_t to_len,
    uint32_t *out_err
) {
    if (out_err) *out_err = 0;
    wchar_t *wfrom = utf8_to_wide_alloc(from_utf8, from_len, 0);
    wchar_t *wto = utf8_to_wide_alloc(to_utf8, to_len, 0);
    if (!wfrom || !wto) {
        free(wfrom);
        free(wto);
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    DWORD err = 0;
    int32_t rc = copy_entry_recursive_w(wfrom, wto, &err);
    SetThreadErrorMode(old_mode, NULL);
    free(wfrom);
    free(wto);
    if (rc != 0 && out_err) *out_err = err;
    return rc;
}

int32_t explorer_win_move_entry(
    const uint8_t *from_utf8,
    size_t from_len,
    const uint8_t *to_utf8,
    size_t to_len,
    uint32_t *out_err
) {
    if (out_err) *out_err = 0;
    wchar_t *wfrom = utf8_to_wide_alloc(from_utf8, from_len, 0);
    wchar_t *wto = utf8_to_wide_alloc(to_utf8, to_len, 0);
    if (!wfrom || !wto) {
        free(wfrom);
        free(wto);
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    BOOL ok = MoveFileExW(wfrom, wto, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok && err == ERROR_NOT_SAME_DEVICE) {
        DWORD fb_err = 0;
        if (copy_entry_recursive_w(wfrom, wto, &fb_err) != 0) {
            err = fb_err;
        } else if (delete_recursive_w(wfrom, &fb_err) != 0) {
            err = fb_err;
        } else {
            ok = TRUE;
            err = 0;
        }
    }
    SetThreadErrorMode(old_mode, NULL);
    free(wfrom);
    free(wto);
    if (!ok && out_err) *out_err = err;
    return ok ? 0 : 1;
}

int32_t explorer_win_delete_permanent(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    DWORD err = 0;
    int32_t rc = delete_recursive_w(wpath, &err);
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);
    if (rc != 0 && out_err) *out_err = err;
    return rc;
}

int32_t explorer_win_shell_open(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    HINSTANCE res = ShellExecuteW(NULL, L"open", wpath, NULL, NULL, SW_SHOWNORMAL);
    DWORD err = ((INT_PTR)res <= 32) ? GetLastError() : 0;
    free(wpath);
    if ((INT_PTR)res <= 32) {
        if (out_err) *out_err = (err != 0) ? err : ERROR_GEN_FAILURE;
        return 1;
    }
    return 0;
}

// Moves packed UTF-8 paths ([u32 len][bytes]...) to the Windows Recycle Bin.
int32_t explorer_win_recycle(const uint8_t *packed, size_t packed_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    if (!packed || packed_len == 0) {
        return 0;
    }
    // First pass: compute total UTF-16 code units (including per-path NUL + final NUL).
    size_t pos = 0;
    size_t total_chars = 1;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos);
        pos += 4;
        if (pos + plen > packed_len) {
            if (out_err) *out_err = ERROR_INVALID_PARAMETER;
            return 1;
        }
        if (plen > 0) {
            int needed = MultiByteToWideChar(CP_UTF8, 0, (const char *)(packed + pos), (int)plen, NULL, 0);
            if (needed <= 0) {
                if (out_err) *out_err = ERROR_INVALID_NAME;
                return 1;
            }
            total_chars += (size_t)needed + 1u;
        }
        pos += plen;
    }
    if (total_chars <= 1) {
        return 0;
    }
    wchar_t *from_buf = (wchar_t *)calloc(total_chars, sizeof(wchar_t));
    if (!from_buf) {
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    pos = 0;
    size_t wpos = 0;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos);
        pos += 4;
        if (plen > 0) {
            int written = MultiByteToWideChar(
                CP_UTF8,
                0,
                (const char *)(packed + pos),
                (int)plen,
                from_buf + wpos,
                (int)(total_chars - wpos)
            );
            if (written <= 0) {
                free(from_buf);
                if (out_err) *out_err = ERROR_INVALID_NAME;
                return 1;
            }
            wpos += (size_t)written;
            from_buf[wpos++] = L'\0';
        }
        pos += plen;
    }
    from_buf[wpos] = L'\0';

    SHFILEOPSTRUCTW op;
    memset(&op, 0, sizeof(op));
    op.wFunc = FO_DELETE;
    op.pFrom = from_buf;
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;

    int rc = SHFileOperationW(&op);
    DWORD err = (rc != 0) ? (DWORD)rc : (op.fAnyOperationsAborted ? ERROR_CANCELLED : 0);
    free(from_buf);
    if (rc != 0 || op.fAnyOperationsAborted) {
        if (out_err) *out_err = err;
        return 1;
    }
    return 0;
}

int32_t explorer_win_set_clipboard_text(const uint8_t *text_utf8, size_t text_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wtext = utf8_to_wide_alloc(text_utf8 ? text_utf8 : (const uint8_t *)"", text_len, 0);
    if (!wtext) {
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    size_t bytes = (wcslen(wtext) + 1u) * sizeof(wchar_t);
    if (!OpenClipboard(NULL)) {
        DWORD err = GetLastError();
        free(wtext);
        if (out_err) *out_err = err;
        return 1;
    }
    if (!EmptyClipboard()) {
        DWORD err = GetLastError();
        CloseClipboard();
        free(wtext);
        if (out_err) *out_err = err;
        return 1;
    }
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hmem) {
        DWORD err = GetLastError();
        CloseClipboard();
        free(wtext);
        if (out_err) *out_err = err;
        return 1;
    }
    void *dst = GlobalLock(hmem);
    if (!dst) {
        DWORD err = GetLastError();
        GlobalFree(hmem);
        CloseClipboard();
        free(wtext);
        if (out_err) *out_err = err;
        return 1;
    }
    memcpy(dst, wtext, bytes);
    GlobalUnlock(hmem);
    free(wtext);
    if (!SetClipboardData(CF_UNICODETEXT, hmem)) {
        DWORD err = GetLastError();
        GlobalFree(hmem);
        CloseClipboard();
        if (out_err) *out_err = err;
        return 1;
    }
    CloseClipboard();
    return 0;
}

#define EXPLORER_MAX_WATCH_SLOTS 8
static SRWLOCK g_watch_lock = SRWLOCK_INIT;
static HANDLE g_watch_handles[EXPLORER_MAX_WATCH_SLOTS] = {0};

static void close_watch_slot_locked(uint32_t slot) {
    HANDLE h = g_watch_handles[slot];
    if (h && h != INVALID_HANDLE_VALUE) {
        FindCloseChangeNotification(h);
    }
    g_watch_handles[slot] = NULL;
}

// Starts or retargets a non-blocking directory watcher for `slot` (0..7).
// Closes any prior handle in `slot` cleanly. Returns 1 on success, 0 on error.
int32_t explorer_win_watch_slot(uint32_t slot, const uint8_t *path_utf8, size_t path_len) {
    if (slot >= EXPLORER_MAX_WATCH_SLOTS || !path_utf8 || path_len == 0) {
        return 0;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 0;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HANDLE h = FindFirstChangeNotificationW(
        wpath,
        FALSE,
        FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_LAST_WRITE
    );
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);

    AcquireSRWLockExclusive(&g_watch_lock);
    close_watch_slot_locked(slot);
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        g_watch_handles[slot] = h;
        ReleaseSRWLockExclusive(&g_watch_lock);
        return 1;
    }
    ReleaseSRWLockExclusive(&g_watch_lock);
    return 0;
}

// Non-blocking poll for directory changes on `slot`. Re-arms when signaled.
// Returns 1 if a change occurred since last poll, 0 otherwise.
int32_t explorer_win_watch_poll(uint32_t slot) {
    if (slot >= EXPLORER_MAX_WATCH_SLOTS) {
        return 0;
    }
    int32_t changed = 0;
    AcquireSRWLockExclusive(&g_watch_lock);
    HANDLE h = g_watch_handles[slot];
    if (h && h != INVALID_HANDLE_VALUE) {
        for (int i = 0; i < 4; i++) {
            DWORD r = WaitForSingleObject(h, 0);
            if (r == WAIT_OBJECT_0) {
                changed = 1;
                if (!FindNextChangeNotification(h)) {
                    close_watch_slot_locked(slot);
                    break;
                }
            } else {
                break;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_watch_lock);
    return changed;
}

// Closes the directory watcher handle in `slot`, if any.
void explorer_win_watch_close(uint32_t slot) {
    if (slot >= EXPLORER_MAX_WATCH_SLOTS) {
        return;
    }
    AcquireSRWLockExclusive(&g_watch_lock);
    close_watch_slot_locked(slot);
    ReleaseSRWLockExclusive(&g_watch_lock);
}

static UINT preferred_drop_effect_format(void) {
    return RegisterClipboardFormatW(L"Preferred DropEffect");
}

// Writes packed UTF-8 paths ([u32 len][bytes]...) as CF_HDROP plus
// Preferred DropEffect (DROPEFFECT_MOVE when is_cut != 0, else DROPEFFECT_COPY).
int32_t explorer_win_set_clipboard_files(
    const uint8_t *packed,
    size_t packed_len,
    uint32_t is_cut,
    uint32_t *out_err
) {
    if (out_err) *out_err = 0;
    if (!packed || packed_len == 0) {
        if (out_err) *out_err = ERROR_INVALID_PARAMETER;
        return 1;
    }

    size_t pos = 0;
    size_t total_chars = 1;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos);
        pos += 4;
        if (pos + plen > packed_len) {
            if (out_err) *out_err = ERROR_INVALID_PARAMETER;
            return 1;
        }
        if (plen > 0) {
            int needed = MultiByteToWideChar(CP_UTF8, 0, (const char *)(packed + pos), (int)plen, NULL, 0);
            if (needed <= 0) {
                if (out_err) *out_err = ERROR_INVALID_NAME;
                return 1;
            }
            total_chars += (size_t)needed + 1u;
        }
        pos += plen;
    }
    if (total_chars <= 1) {
        if (out_err) *out_err = ERROR_INVALID_PARAMETER;
        return 1;
    }

    size_t drop_bytes = sizeof(DROPFILES) + total_chars * sizeof(wchar_t);
    HGLOBAL hdrop = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, drop_bytes);
    if (!hdrop) {
        if (out_err) *out_err = GetLastError();
        return 1;
    }
    DROPFILES *df = (DROPFILES *)GlobalLock(hdrop);
    if (!df) {
        DWORD err = GetLastError();
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    df->pFiles = (DWORD)sizeof(DROPFILES);
    df->fWide = TRUE;
    wchar_t *dst = (wchar_t *)((uint8_t *)df + sizeof(DROPFILES));

    pos = 0;
    size_t wpos = 0;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos);
        pos += 4;
        if (plen > 0) {
            int written = MultiByteToWideChar(
                CP_UTF8,
                0,
                (const char *)(packed + pos),
                (int)plen,
                dst + wpos,
                (int)(total_chars - wpos)
            );
            if (written <= 0) {
                GlobalUnlock(hdrop);
                GlobalFree(hdrop);
                if (out_err) *out_err = ERROR_INVALID_NAME;
                return 1;
            }
            wpos += (size_t)written;
            dst[wpos++] = L'\0';
        }
        pos += plen;
    }
    dst[wpos] = L'\0';
    GlobalUnlock(hdrop);

    HGLOBAL heffect = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DWORD));
    if (!heffect) {
        DWORD err = GetLastError();
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    DWORD *eff_ptr = (DWORD *)GlobalLock(heffect);
    if (!eff_ptr) {
        DWORD err = GetLastError();
        GlobalFree(heffect);
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    *eff_ptr = is_cut ? DROPEFFECT_MOVE : DROPEFFECT_COPY;
    GlobalUnlock(heffect);

    if (!OpenClipboard(NULL)) {
        DWORD err = GetLastError();
        GlobalFree(heffect);
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    if (!EmptyClipboard()) {
        DWORD err = GetLastError();
        CloseClipboard();
        GlobalFree(heffect);
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    if (!SetClipboardData(CF_HDROP, hdrop)) {
        DWORD err = GetLastError();
        CloseClipboard();
        GlobalFree(heffect);
        GlobalFree(hdrop);
        if (out_err) *out_err = err;
        return 1;
    }
    UINT fmt = preferred_drop_effect_format();
    if (fmt == 0 || !SetClipboardData(fmt, heffect)) {
        GlobalFree(heffect);
    }
    CloseClipboard();
    return 0;
}

// Reads CF_HDROP + Preferred DropEffect from the Windows clipboard into packed
// UTF-8 buffer ([u32 len][bytes]...). Returns 0 ok (empty if absent), 2 if
// buffer too small (*out_len set to required byte length).
int32_t explorer_win_get_clipboard_files(
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len,
    uint32_t *out_is_cut,
    uint32_t *out_count
) {
    if (out_len) *out_len = 0;
    if (out_is_cut) *out_is_cut = 0;
    if (out_count) *out_count = 0;

    if (!IsClipboardFormatAvailable(CF_HDROP)) {
        return 0;
    }
    if (!OpenClipboard(NULL)) {
        return 0;
    }

    HANDLE hdata = GetClipboardData(CF_HDROP);
    if (!hdata) {
        CloseClipboard();
        return 0;
    }
    HDROP hdrop = (HDROP)hdata;

    uint32_t is_cut = 0;
    UINT fmt = preferred_drop_effect_format();
    if (fmt != 0 && IsClipboardFormatAvailable(fmt)) {
        HANDLE heff = GetClipboardData(fmt);
        if (heff) {
            const DWORD *eff_ptr = (const DWORD *)GlobalLock(heff);
            if (eff_ptr) {
                DWORD eff = *eff_ptr;
                if ((eff & DROPEFFECT_MOVE) != 0 && (eff & DROPEFFECT_COPY) == 0) {
                    is_cut = 1u;
                }
                GlobalUnlock(heff);
            }
        }
    }

    UINT file_count = DragQueryFileW(hdrop, 0xFFFFFFFFu, NULL, 0);
    size_t pos = 0;
    uint32_t written_count = 0;
    int overflow = 0;

    for (UINT i = 0; i < file_count; i++) {
        UINT wchars = DragQueryFileW(hdrop, i, NULL, 0);
        if (wchars == 0) {
            continue;
        }
        wchar_t *wbuf = (wchar_t *)malloc(((size_t)wchars + 1u) * sizeof(wchar_t));
        if (!wbuf) {
            continue;
        }
        UINT got = DragQueryFileW(hdrop, i, wbuf, wchars + 1u);
        if (got == 0) {
            free(wbuf);
            continue;
        }
        int utf8_len = wide_to_utf8(wbuf, (int)got, NULL, 0);
        if (utf8_len <= 0) {
            free(wbuf);
            continue;
        }
        size_t rec_size = 4u + (size_t)utf8_len;
        if (pos + rec_size > out_cap || !out_buf) {
            overflow = 1;
            pos += rec_size;
            written_count++;
            free(wbuf);
            continue;
        }
        write_u32_le(out_buf + pos, (uint32_t)utf8_len);
        wide_to_utf8(wbuf, (int)got, out_buf + pos + 4, utf8_len);
        pos += rec_size;
        written_count++;
        free(wbuf);
    }

    CloseClipboard();
    if (out_len) *out_len = (uint64_t)pos;
    if (out_is_cut) *out_is_cut = is_cut;
    if (out_count) *out_count = written_count;
    return overflow ? 2 : 0;
}

// Clears the Windows clipboard if it currently holds CF_HDROP file data.
void explorer_win_clear_clipboard_files(void) {
    if (!IsClipboardFormatAvailable(CF_HDROP)) {
        return;
    }
    if (!OpenClipboard(NULL)) {
        return;
    }
    if (IsClipboardFormatAvailable(CF_HDROP)) {
        EmptyClipboard();
    }
    CloseClipboard();
}

// Reads a UTF-8 file (up to 1 MiB) into out_buf.
// Returns 0 ok, 1 missing/unreadable/too large, 2 buffer too small (*out_len = required).
int32_t explorer_win_read_file_text(
    const uint8_t *path_utf8,
    size_t path_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!path_utf8 || path_len == 0) {
        return 1;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HANDLE h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 || size.QuadPart > (1024LL * 1024LL)) {
        CloseHandle(h);
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    size_t fsize = (size_t)size.QuadPart;
    if (out_len) *out_len = (uint64_t)fsize;
    if (fsize > out_cap || (fsize > 0 && !out_buf)) {
        CloseHandle(h);
        SetThreadErrorMode(old_mode, NULL);
        return 2;
    }
    size_t total_read = 0;
    while (total_read < fsize) {
        DWORD got = 0;
        if (!ReadFile(h, out_buf + total_read, (DWORD)(fsize - total_read), &got, NULL) || got == 0) {
            CloseHandle(h);
            SetThreadErrorMode(old_mode, NULL);
            return 1;
        }
        total_read += (size_t)got;
    }
    CloseHandle(h);
    SetThreadErrorMode(old_mode, NULL);
    return 0;
}

// Atomically writes UTF-8 text to path_utf8 (creating parent dir if needed).
// Returns 0 on success, 1 on failure.
int32_t explorer_win_write_file_atomic(
    const uint8_t *path_utf8,
    size_t path_len,
    const uint8_t *data,
    size_t data_len
) {
    if (!path_utf8 || path_len == 0) {
        return 1;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 4);
    if (!wpath) {
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    // Ensure immediate parent directory exists.
    size_t wlen = wcslen(wpath);
    wchar_t *last_sep = NULL;
    for (size_t i = 0; i < wlen; i++) {
        if (wpath[i] == L'\\' || wpath[i] == L'/') {
            last_sep = wpath + i;
        }
    }
    if (last_sep && last_sep > wpath + 2) {
        wchar_t saved = *last_sep;
        *last_sep = L'\0';
        CreateDirectoryW(wpath, NULL);
        *last_sep = saved;
    }

    wchar_t *wtmp = (wchar_t *)malloc((wlen + 5u) * sizeof(wchar_t));
    if (!wtmp) {
        free(wpath);
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    memcpy(wtmp, wpath, wlen * sizeof(wchar_t));
    memcpy(wtmp + wlen, L".tmp", 5u * sizeof(wchar_t));

    HANDLE h = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        free(wtmp);
        free(wpath);
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    size_t written_total = 0;
    int ok = 1;
    while (written_total < data_len) {
        DWORD wrote = 0;
        if (!WriteFile(h, data + written_total, (DWORD)(data_len - written_total), &wrote, NULL) || wrote == 0) {
            ok = 0;
            break;
        }
        written_total += (size_t)wrote;
    }
    if (ok) {
        FlushFileBuffers(h);
    }
    CloseHandle(h);
    if (ok) {
        if (!MoveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            ok = 0;
            DeleteFileW(wtmp);
        }
    } else {
        DeleteFileW(wtmp);
    }
    free(wtmp);
    free(wpath);
    SetThreadErrorMode(old_mode, NULL);
    return ok ? 0 : 1;
}

// Opens Windows Terminal (falling back to PowerShell) rooted at dir_utf8.
int32_t explorer_win_open_in_terminal(const uint8_t *dir_utf8, size_t dir_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wdir = utf8_to_wide_alloc(dir_utf8, dir_len, 2);
    if (!wdir) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    size_t wlen = wcslen(wdir);
    // Strip trailing backslash on non-root paths so \" doesn't escape the closing quote.
    int is_root = (wlen == 3 && wdir[1] == L':' && wdir[2] == L'\\');
    if (!is_root && wlen > 0 && (wdir[wlen - 1] == L'\\' || wdir[wlen - 1] == L'/')) {
        wdir[--wlen] = L'\0';
    }
    // Format: -d "<dir>" (for drive roots like C:\, double trailing backslash to C:\\).
    size_t extra = is_root ? 1u : 0u;
    size_t params_len = wlen + extra + 8u;
    wchar_t *params = (wchar_t *)malloc(params_len * sizeof(wchar_t));
    if (!params) {
        free(wdir);
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    memcpy(params, L"-d \"", 4u * sizeof(wchar_t));
    memcpy(params + 4, wdir, wlen * sizeof(wchar_t));
    size_t ppos = 4u + wlen;
    if (is_root) {
        params[ppos++] = L'\\';
    }
    params[ppos++] = L'"';
    params[ppos] = L'\0';

    HINSTANCE res = ShellExecuteW(NULL, L"open", L"wt.exe", params, wdir, SW_SHOWNORMAL);
    free(params);
    if ((INT_PTR)res <= 32) {
        res = ShellExecuteW(NULL, L"open", L"powershell.exe", L"-NoExit", wdir, SW_SHOWNORMAL);
    }
    DWORD err = ((INT_PTR)res <= 32) ? GetLastError() : 0;
    free(wdir);
    if ((INT_PTR)res <= 32) {
        if (out_err) *out_err = (err != 0) ? err : ERROR_GEN_FAILURE;
        return 1;
    }
    return 0;
}

// Displays the native Windows Properties dialog for path_utf8.
int32_t explorer_win_show_properties(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    SHELLEXECUTEINFOW sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_INVOKEIDLIST;
    sei.lpVerb = L"properties";
    sei.lpFile = wpath;
    sei.nShow = SW_SHOW;
    BOOL ok = ShellExecuteExW(&sei);
    DWORD err = ok ? 0 : GetLastError();
    free(wpath);
    if (!ok) {
        if (out_err) *out_err = (err != 0) ? err : ERROR_GEN_FAILURE;
        return 1;
    }
    return 0;
}

// Opens Windows File Explorer selecting path_utf8 (/select,"<path>").
int32_t explorer_win_reveal_in_explorer(const uint8_t *path_utf8, size_t path_len, uint32_t *out_err) {
    if (out_err) *out_err = 0;
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    size_t wlen = wcslen(wpath);
    wchar_t *params = (wchar_t *)malloc((wlen + 12u) * sizeof(wchar_t));
    if (!params) {
        free(wpath);
        if (out_err) *out_err = ERROR_NOT_ENOUGH_MEMORY;
        return 1;
    }
    memcpy(params, L"/select,\"", 9u * sizeof(wchar_t));
    memcpy(params + 9, wpath, wlen * sizeof(wchar_t));
    params[9u + wlen] = L'"';
    params[10u + wlen] = L'\0';

    HINSTANCE res = ShellExecuteW(NULL, L"open", L"explorer.exe", params, NULL, SW_SHOWNORMAL);
    DWORD err = ((INT_PTR)res <= 32) ? GetLastError() : 0;
    free(params);
    free(wpath);
    if ((INT_PTR)res <= 32) {
        if (out_err) *out_err = (err != 0) ? err : ERROR_GEN_FAILURE;
        return 1;
    }
    return 0;
}

// Reads up to out_cap bytes from the start of path_utf8 (sharing read/write/delete).
// Returns 0 on success (*out_len = bytes read), 1 on failure.
int32_t explorer_win_read_file_head(
    const uint8_t *path_utf8,
    size_t path_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!path_utf8 || path_len == 0 || !out_buf || out_cap == 0) {
        return 1;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    DWORD chunk = (out_cap > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (DWORD)out_cap;
    DWORD got = 0;
    BOOL ok = ReadFile(h, out_buf, chunk, &got, NULL);
    CloseHandle(h);
    SetThreadErrorMode(old_mode, NULL);
    if (!ok) {
        return 1;
    }
    if (out_len) *out_len = (uint64_t)got;
    return 0;
}

static void ensure_parent_dirs_w(wchar_t *wpath) {
    size_t len = wcslen(wpath);
    for (size_t i = 3; i < len; i++) {
        if (wpath[i] == L'\\' || wpath[i] == L'/') {
            wchar_t saved = wpath[i];
            wpath[i] = L'\0';
            CreateDirectoryW(wpath, NULL);
            wpath[i] = saved;
        }
    }
}

// Writes raw bytes to path_utf8, creating missing parent directories recursively.
int32_t explorer_win_write_file_bytes(
    const uint8_t *path_utf8,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    uint32_t *out_err
) {
    if (out_err) *out_err = 0;
    if (!path_utf8 || path_len == 0) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        if (out_err) *out_err = ERROR_INVALID_NAME;
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    ensure_parent_dirs_w(wpath);
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    int ok = (h != INVALID_HANDLE_VALUE);
    if (ok) {
        size_t pos = 0;
        while (pos < data_len) {
            DWORD wrote = 0;
            DWORD chunk = (data_len - pos > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (DWORD)(data_len - pos);
            if (!WriteFile(h, data + pos, chunk, &wrote, NULL) || wrote == 0) {
                err = GetLastError();
                ok = 0;
                break;
            }
            pos += (size_t)wrote;
        }
        CloseHandle(h);
    }
    SetThreadErrorMode(old_mode, NULL);
    free(wpath);
    if (!ok && out_err) *out_err = err;
    return ok ? 0 : 1;
}

// Runs `git -C "<repo_root>" status --porcelain=v1 -uall --no-optional-locks`
// with CREATE_NO_WINDOW (never flashes a console), bounded stdout capture, and
// a 1500 ms timeout. Returns 0 on success (exit code 0), 1 on error/timeout.
int32_t explorer_win_run_git_status(
    const uint8_t *repo_utf8,
    size_t repo_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!repo_utf8 || repo_len == 0 || !out_buf || out_cap == 0) {
        return 1;
    }
    wchar_t *wdir = utf8_to_wide_alloc(repo_utf8, repo_len, 2);
    if (!wdir) {
        return 1;
    }
    size_t wlen = wcslen(wdir);
    int is_root = (wlen == 3 && wdir[1] == L':' && wdir[2] == L'\\');
    if (!is_root && wlen > 0 && (wdir[wlen - 1] == L'\\' || wdir[wlen - 1] == L'/')) {
        wdir[--wlen] = L'\0';
    }

    // Build mutable command line: git -C "<dir>" status --porcelain=v1 -uall --no-optional-locks
    const wchar_t *prefix = L"git -C \"";
    const wchar_t *suffix = L"\" status --porcelain=v1 -uall --no-optional-locks";
    size_t extra = is_root ? 1u : 0u;
    size_t cmd_len = wcslen(prefix) + wlen + extra + wcslen(suffix) + 1u;
    wchar_t *cmd = (wchar_t *)malloc(cmd_len * sizeof(wchar_t));
    if (!cmd) {
        free(wdir);
        return 1;
    }
    size_t pos = 0;
    size_t plen = wcslen(prefix);
    size_t slen = wcslen(suffix);
    memcpy(cmd + pos, prefix, plen * sizeof(wchar_t)); pos += plen;
    memcpy(cmd + pos, wdir, wlen * sizeof(wchar_t)); pos += wlen;
    if (is_root) { cmd[pos++] = L'\\'; }
    memcpy(cmd + pos, suffix, slen * sizeof(wchar_t)); pos += slen;
    cmd[pos] = L'\0';

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE read_pipe = NULL;
    HANDLE write_pipe = NULL;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
        free(cmd);
        free(wdir);
        return 1;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    HANDLE nul_in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE nul_err = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_pipe;
    si.hStdError = (nul_err != INVALID_HANDLE_VALUE) ? nul_err : write_pipe;
    si.hStdInput = (nul_in != INVALID_HANDLE_VALUE) ? nul_in : NULL;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    BOOL created = CreateProcessW(
        NULL,
        cmd,
        NULL,
        NULL,
        TRUE,
        CREATE_NO_WINDOW,
        NULL,
        wdir,
        &si,
        &pi
    );

    CloseHandle(write_pipe);
    if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
    if (nul_err != INVALID_HANDLE_VALUE) CloseHandle(nul_err);
    free(cmd);
    free(wdir);

    if (!created) {
        CloseHandle(read_pipe);
        return 1;
    }

    ULONGLONG deadline = GetTickCount64() + 1500ULL;
    size_t total = 0;
    int timed_out = 0;

    while (1) {
        DWORD avail = 0;
        if (PeekNamedPipe(read_pipe, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            if (total < out_cap) {
                DWORD want = (DWORD)((out_cap - total < (size_t)avail) ? (out_cap - total) : (size_t)avail);
                DWORD got = 0;
                if (ReadFile(read_pipe, out_buf + total, want, &got, NULL) && got > 0) {
                    total += (size_t)got;
                }
            } else {
                // Drain overflow so child doesn't block on a full pipe.
                uint8_t sink[1024];
                DWORD got = 0;
                if (!ReadFile(read_pipe, sink, sizeof(sink), &got, NULL) || got == 0) {
                    break;
                }
            }
            continue;
        }
        DWORD wait_rc = WaitForSingleObject(pi.hProcess, 10);
        if (wait_rc == WAIT_OBJECT_0) {
            // Drain any remaining bytes flushed right as process exited.
            while (total < out_cap) {
                DWORD avail2 = 0;
                if (!PeekNamedPipe(read_pipe, NULL, 0, NULL, &avail2, NULL) || avail2 == 0) {
                    break;
                }
                DWORD want = (DWORD)((out_cap - total < (size_t)avail2) ? (out_cap - total) : (size_t)avail2);
                DWORD got = 0;
                if (!ReadFile(read_pipe, out_buf + total, want, &got, NULL) || got == 0) {
                    break;
                }
                total += (size_t)got;
            }
            break;
        }
        if (GetTickCount64() >= deadline) {
            timed_out = 1;
            TerminateProcess(pi.hProcess, 1u);
            WaitForSingleObject(pi.hProcess, 200);
            break;
        }
    }

    DWORD exit_code = 1;
    if (!timed_out) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    CloseHandle(read_pipe);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (timed_out || exit_code != 0) {
        return 1;
    }
    if (out_len) *out_len = (uint64_t)total;
    return 0;
}

// Reads up to out_cap bytes starting at byte `offset` in path_utf8.
// Returns 0 on success (*out_len = bytes read), 1 on failure.
int32_t explorer_win_read_file_range(
    const uint8_t *path_utf8,
    size_t path_len,
    uint64_t offset,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!path_utf8 || path_len == 0 || !out_buf || out_cap == 0 || offset > 0x7FFFFFFFFFFFFFFFULL) {
        return 1;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 1;
    }
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        CloseHandle(h);
        SetThreadErrorMode(old_mode, NULL);
        return 1;
    }
    size_t total = 0;
    BOOL ok = TRUE;
    while (total < out_cap) {
        size_t rem = out_cap - total;
        DWORD chunk = (rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (DWORD)rem;
        DWORD got = 0;
        ok = ReadFile(h, out_buf + total, chunk, &got, NULL);
        if (!ok || got == 0) {
            break;
        }
        total += (size_t)got;
    }
    CloseHandle(h);
    SetThreadErrorMode(old_mode, NULL);
    if (!ok) {
        return 1;
    }
    if (out_len) *out_len = (uint64_t)total;
    return 0;
}

static const IID EXPLORER_IID_IShellItemImageFactory = {
    0xbcc18b79u, 0xba16u, 0x442fu,
    { 0x80u, 0xc4u, 0x8au, 0x59u, 0xc3u, 0x0cu, 0x46u, 0x3bu }
};

// Extracts a top-down RGBA8 thumbnail via Windows Shell `IShellItemImageFactory`.
// Tries SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK first (skipping generic icons),
// then falls back without SIIGBF_THUMBNAILONLY for RAW codecs that require it.
// Returns 0 on success with *out_w, *out_h, and RGBA8 bytes written to out_rgba; 1 on failure.
int32_t explorer_win_shell_thumbnail(
    const uint8_t *path_utf8,
    size_t path_len,
    uint32_t max_dim,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t *out_rgba,
    size_t out_cap
) {
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    if (!path_utf8 || path_len == 0 || max_dim == 0 || !out_w || !out_h || !out_rgba || out_cap == 0) {
        return 1;
    }
    if (max_dim > 1024u) {
        max_dim = 1024u;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path_utf8, path_len, 0);
    if (!wpath) {
        return 1;
    }

    int32_t rc = 1;
    IShellItemImageFactory *factory = NULL;
    HBITMAP hbmp = NULL;
    uint8_t *tmp_bgra = NULL;
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    int need_uninit = (hr_co == S_OK || hr_co == S_FALSE);

    HRESULT hr = SHCreateItemFromParsingName(
        wpath,
        NULL,
        &EXPLORER_IID_IShellItemImageFactory,
        (void **)&factory
    );
    free(wpath);
    wpath = NULL;
    if (FAILED(hr) || !factory) {
        goto cleanup;
    }

    SIZE sz;
    sz.cx = (LONG)max_dim;
    sz.cy = (LONG)max_dim;
    hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &hbmp);
    if (FAILED(hr) || !hbmp) {
        hbmp = NULL;
        hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_THUMBNAILONLY, &hbmp);
    }
    if (FAILED(hr) || !hbmp) {
        hbmp = NULL;
        hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_BIGGERSIZEOK, &hbmp);
    }
    if (FAILED(hr) || !hbmp) {
        hbmp = NULL;
        goto cleanup;
    }

    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    if (GetObjectW(hbmp, sizeof(bm), &bm) == 0 || bm.bmWidth <= 0 || bm.bmHeight == 0) {
        goto cleanup;
    }
    uint32_t src_w = (uint32_t)bm.bmWidth;
    uint32_t src_h = (uint32_t)(bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight);
    if (src_w == 0 || src_h == 0 || src_w > 4096u || src_h > 4096u) {
        goto cleanup;
    }

    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = (LONG)src_w;
    bi.bmiHeader.biHeight = -(LONG)src_h; // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    size_t src_bytes = (size_t)src_w * (size_t)src_h * 4u;
    uint32_t dst_w = src_w;
    uint32_t dst_h = src_h;
    int need_scale = (src_w > max_dim || src_h > max_dim || src_bytes > out_cap);
    uint8_t *dib_dst = out_rgba;
    if (need_scale) {
        double sx = (double)max_dim / (double)src_w;
        double sy = (double)max_dim / (double)src_h;
        double scale = (sx < sy) ? sx : sy;
        if (scale > 1.0) scale = 1.0;
        dst_w = (uint32_t)((double)src_w * scale);
        dst_h = (uint32_t)((double)src_h * scale);
        if (dst_w < 1u) dst_w = 1u;
        if (dst_h < 1u) dst_h = 1u;
        if ((uint64_t)dst_w * (uint64_t)dst_h * 4ULL > (uint64_t)out_cap) {
            goto cleanup;
        }
        tmp_bgra = (uint8_t *)malloc(src_bytes);
        if (!tmp_bgra) {
            goto cleanup;
        }
        dib_dst = tmp_bgra;
    }

    HDC hdc = GetDC(NULL);
    if (!hdc) {
        goto cleanup;
    }
    int lines = GetDIBits(hdc, hbmp, 0, src_h, dib_dst, &bi, DIB_RGB_COLORS);
    ReleaseDC(NULL, hdc);
    if (lines != (int)src_h) {
        goto cleanup;
    }

    size_t dst_count = (size_t)dst_w * (size_t)dst_h;
    int any_alpha = 0;
    if (need_scale) {
        for (uint32_t y = 0; y < dst_h; y++) {
            uint32_t sy = (uint32_t)(((uint64_t)y * (uint64_t)src_h) / (uint64_t)dst_h);
            for (uint32_t x = 0; x < dst_w; x++) {
                uint32_t sx = (uint32_t)(((uint64_t)x * (uint64_t)src_w) / (uint64_t)dst_w);
                const uint8_t *sp = tmp_bgra + ((size_t)sy * (size_t)src_w + (size_t)sx) * 4u;
                uint8_t *dp = out_rgba + ((size_t)y * (size_t)dst_w + (size_t)x) * 4u;
                dp[0] = sp[2];
                dp[1] = sp[1];
                dp[2] = sp[0];
                dp[3] = sp[3];
                if (sp[3] != 0) any_alpha = 1;
            }
        }
    } else {
        for (size_t i = 0; i < dst_count; i++) {
            uint8_t *p = out_rgba + i * 4u;
            uint8_t b = p[0];
            uint8_t r = p[2];
            p[0] = r;
            p[2] = b;
            if (p[3] != 0) any_alpha = 1;
        }
    }
    if (!any_alpha) {
        for (size_t i = 0; i < dst_count; i++) {
            out_rgba[i * 4u + 3u] = 255u;
        }
    }

    *out_w = dst_w;
    *out_h = dst_h;
    rc = 0;

cleanup:
    if (tmp_bgra) free(tmp_bgra);
    if (hbmp) DeleteObject(hbmp);
    if (factory) factory->lpVtbl->Release(factory);
    if (need_uninit) CoUninitialize();
    return rc;
}

// =============================================================================
// Non-blocking 3-slot background worker pool (File Op, Git Status, Folder Sizes)
// =============================================================================

static SRWLOCK g_job_id_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_job_done_cv = CONDITION_VARIABLE_INIT;
static uint64_t g_next_job_id = 1ULL;
static int media_is_busy_c(void);

static void notify_job_done(void) {
    AcquireSRWLockExclusive(&g_job_id_lock);
    WakeAllConditionVariable(&g_job_done_cv);
    ReleaseSRWLockExclusive(&g_job_id_lock);
}

static uint64_t alloc_job_id(void) {
    AcquireSRWLockExclusive(&g_job_id_lock);
    uint64_t id = g_next_job_id++;
    if (g_next_job_id == 0ULL) g_next_job_id = 1ULL;
    ReleaseSRWLockExclusive(&g_job_id_lock);
    return id;
}

static void write_bytes_slice(uint8_t *dst, size_t *pos, const void *src, size_t len) {
    if (len > 0) {
        memcpy(dst + *pos, src, len);
        *pos += len;
    }
}

static uint64_t file_size_w(const wchar_t *wpath) {
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) {
        return 0ULL;
    }
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return 0ULL;
    }
    return ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
}

// --- Slot A: File Op worker (0 = Copy, 1 = Move, 2 = DeletePermanent) ---

typedef struct FileOpPair {
    wchar_t *src;
    wchar_t *dst;
} FileOpPair;

typedef struct FileOpArgs {
    uint64_t job_id;
    uint32_t kind;
    char label[256];
    uint32_t label_len;
    FileOpPair *pairs;
    uint64_t count;
} FileOpArgs;

typedef struct JobProgressSnap {
    uint64_t job_id;
    uint32_t kind;
    char label[256];
    uint32_t label_len;
    uint64_t done;
    uint64_t total;
    uint64_t bytes_done;
    int running;
    int finished;
    int cancelled;
    uint32_t error_code;
} JobProgressSnap;

static SRWLOCK g_file_job_lock = SRWLOCK_INIT;
static volatile LONG g_file_job_cancel = 0;
static JobProgressSnap g_file_active = {0};
static int g_file_has_completed = 0;
static JobProgressSnap g_file_completed = {0};

static void free_file_op_args(FileOpArgs *args) {
    if (!args) return;
    if (args->pairs) {
        for (uint64_t i = 0; i < args->count; i++) {
            free(args->pairs[i].src);
            free(args->pairs[i].dst);
        }
        free(args->pairs);
    }
    free(args);
}

static DWORD WINAPI file_op_worker_proc(LPVOID param) {
    FileOpArgs *args = (FileOpArgs *)param;
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    uint64_t done = 0;
    uint64_t bytes_done = 0;
    int cancelled = 0;
    DWORD err_code = 0;

    for (uint64_t i = 0; i < args->count; i++) {
        if (InterlockedCompareExchange(&g_file_job_cancel, 0, 0) != 0) {
            cancelled = 1;
            break;
        }
        const wchar_t *src = args->pairs[i].src;
        const wchar_t *dst = args->pairs[i].dst;
        uint64_t sz = (args->kind == 2u) ? 0ULL : file_size_w(src);
        int32_t rc = 0;
        DWORD item_err = 0;

        if (args->kind == 0u) {
            if (!src || !dst) {
                rc = 1;
                item_err = ERROR_INVALID_PARAMETER;
            } else {
                rc = copy_entry_recursive_w(src, dst, &item_err);
            }
        } else if (args->kind == 1u) {
            if (!src || !dst) {
                rc = 1;
                item_err = ERROR_INVALID_PARAMETER;
            } else {
                BOOL ok = MoveFileExW(src, dst, MOVEFILE_WRITE_THROUGH);
                if (!ok) {
                    DWORD mv_err = GetLastError();
                    if (mv_err == ERROR_NOT_SAME_DEVICE) {
                        if (copy_entry_recursive_w(src, dst, &item_err) != 0) {
                            rc = 1;
                        } else if (delete_recursive_w(src, &item_err) != 0) {
                            rc = 1;
                        }
                    } else {
                        rc = 1;
                        item_err = mv_err;
                    }
                }
            }
        } else if (args->kind == 2u) {
            if (!src) {
                rc = 1;
                item_err = ERROR_INVALID_PARAMETER;
            } else {
                rc = delete_recursive_w(src, &item_err);
            }
        } else {
            rc = 1;
            item_err = ERROR_INVALID_PARAMETER;
        }

        if (rc != 0) {
            err_code = item_err ? item_err : ERROR_GEN_FAILURE;
            break;
        }
        done++;
        bytes_done += sz;
        AcquireSRWLockExclusive(&g_file_job_lock);
        if (g_file_active.job_id == args->job_id) {
            g_file_active.done = done;
            g_file_active.bytes_done = bytes_done;
        }
        ReleaseSRWLockExclusive(&g_file_job_lock);
    }

    SetThreadErrorMode(old_mode, NULL);

    AcquireSRWLockExclusive(&g_file_job_lock);
    if (g_file_active.job_id == args->job_id) {
        g_file_active.done = done;
        g_file_active.bytes_done = bytes_done;
        g_file_active.running = 0;
        g_file_active.finished = 1;
        g_file_active.cancelled = cancelled;
        g_file_active.error_code = (uint32_t)err_code;
        g_file_completed = g_file_active;
        g_file_has_completed = 1;
    }
    ReleaseSRWLockExclusive(&g_file_job_lock);

    free_file_op_args(args);
    notify_job_done();
    return 0;
}

// Starts a background Copy (0), Move (1), or DeletePermanent (2) batch.
// packed format: [u32 src_len][src][u32 dst_len][dst]...
// Returns monotonic job_id > 0 on launch, or 0 if busy/invalid.
uint64_t explorer_win_job_start_file_op(
    uint32_t kind,
    const uint8_t *label_utf8,
    size_t label_len,
    const uint8_t *packed,
    size_t packed_len
) {
    if (kind > 2u || !packed || packed_len == 0) {
        return 0ULL;
    }
    // Count pairs first.
    size_t pos = 0;
    uint64_t count = 0;
    while (pos + 4 <= packed_len) {
        uint32_t slen = read_u32_le(packed + pos);
        pos += 4;
        if (pos + slen > packed_len) return 0ULL;
        pos += slen;
        if (pos + 4 > packed_len) return 0ULL;
        uint32_t dlen = read_u32_le(packed + pos);
        pos += 4;
        if (pos + dlen > packed_len) return 0ULL;
        pos += dlen;
        count++;
    }
    if (count == 0) {
        return 0ULL;
    }

    AcquireSRWLockExclusive(&g_file_job_lock);
    if (g_file_active.running) {
        ReleaseSRWLockExclusive(&g_file_job_lock);
        return 0ULL;
    }
    ReleaseSRWLockExclusive(&g_file_job_lock);

    FileOpArgs *args = (FileOpArgs *)calloc(1, sizeof(FileOpArgs));
    if (!args) return 0ULL;
    args->pairs = (FileOpPair *)calloc((size_t)count, sizeof(FileOpPair));
    if (!args->pairs) {
        free(args);
        return 0ULL;
    }
    args->kind = kind;
    args->count = count;
    if (label_utf8 && label_len > 0) {
        size_t copy_l = (label_len > 255u) ? 255u : label_len;
        memcpy(args->label, label_utf8, copy_l);
        args->label_len = (uint32_t)copy_l;
    }

    pos = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint32_t slen = read_u32_le(packed + pos);
        pos += 4;
        if (slen > 0) {
            args->pairs[i].src = utf8_to_wide_alloc(packed + pos, slen, 0);
            if (!args->pairs[i].src) {
                free_file_op_args(args);
                return 0ULL;
            }
        }
        pos += slen;
        uint32_t dlen = read_u32_le(packed + pos);
        pos += 4;
        if (dlen > 0) {
            args->pairs[i].dst = utf8_to_wide_alloc(packed + pos, dlen, 0);
            if (!args->pairs[i].dst) {
                free_file_op_args(args);
                return 0ULL;
            }
        }
        pos += dlen;
    }

    uint64_t job_id = alloc_job_id();
    args->job_id = job_id;

    AcquireSRWLockExclusive(&g_file_job_lock);
    if (g_file_active.running) {
        ReleaseSRWLockExclusive(&g_file_job_lock);
        free_file_op_args(args);
        return 0ULL;
    }
    memset(&g_file_active, 0, sizeof(g_file_active));
    g_file_active.job_id = job_id;
    g_file_active.kind = kind;
    if (args->label_len > 0) {
        memcpy(g_file_active.label, args->label, args->label_len);
    }
    g_file_active.label_len = args->label_len;
    g_file_active.total = count;
    g_file_active.running = 1;
    InterlockedExchange(&g_file_job_cancel, 0);
    ReleaseSRWLockExclusive(&g_file_job_lock);

    HANDLE ht = CreateThread(NULL, 0, file_op_worker_proc, args, 0, NULL);
    if (!ht) {
        AcquireSRWLockExclusive(&g_file_job_lock);
        g_file_active.running = 0;
        g_file_active.finished = 1;
        g_file_active.error_code = ERROR_NOT_ENOUGH_MEMORY;
        ReleaseSRWLockExclusive(&g_file_job_lock);
        free_file_op_args(args);
        return 0ULL;
    }
    CloseHandle(ht);
    return job_id;
}

// --- Slot B: Git Status worker ---

typedef struct GitJobArgs {
    uint64_t job_id;
    uint8_t *dir_utf8;
    size_t dir_len;
} GitJobArgs;

typedef struct GitJobDoneBuf {
    int valid;
    uint64_t job_id;
    int in_repo;
    uint8_t *dir_utf8;
    size_t dir_len;
    uint8_t *root_utf8;
    size_t root_len;
    uint8_t *head_utf8;
    size_t head_len;
    uint8_t *porc_utf8;
    size_t porc_len;
} GitJobDoneBuf;

static SRWLOCK g_git_job_lock = SRWLOCK_INIT;
static uint64_t g_git_latest_id = 0ULL;
static GitJobDoneBuf g_git_done = {0};

static void clear_git_done_locked(void) {
    free(g_git_done.dir_utf8);
    free(g_git_done.root_utf8);
    free(g_git_done.head_utf8);
    free(g_git_done.porc_utf8);
    memset(&g_git_done, 0, sizeof(g_git_done));
}

static int find_git_root_w(
    const wchar_t *start_dir,
    wchar_t **out_root,
    uint8_t *out_head,
    size_t head_cap,
    size_t *out_head_len
) {
    *out_root = NULL;
    *out_head_len = 0;
    size_t cur_len = wcslen(start_dir);
    wchar_t *cur = (wchar_t *)malloc((cur_len + 1u) * sizeof(wchar_t));
    if (!cur) return 0;
    memcpy(cur, start_dir, (cur_len + 1u) * sizeof(wchar_t));

    // Strip trailing backslash except for drive roots like C:\.
    while (cur_len > 3u && (cur[cur_len - 1u] == L'\\' || cur[cur_len - 1u] == L'/')) {
        cur[--cur_len] = L'\0';
    }

    for (int step = 0; step < 64 && cur_len > 0; step++) {
        size_t sep = (cur[cur_len - 1u] == L'\\') ? 0u : 1u;
        size_t hp_len = cur_len + sep + 9u; // ".git\HEAD"
        wchar_t *hp = (wchar_t *)malloc((hp_len + 1u) * sizeof(wchar_t));
        if (!hp) break;
        memcpy(hp, cur, cur_len * sizeof(wchar_t));
        size_t p = cur_len;
        if (sep) hp[p++] = L'\\';
        memcpy(hp + p, L".git\\HEAD", 10u * sizeof(wchar_t));

        HANDLE h = CreateFileW(
            hp,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );
        free(hp);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD got = 0;
            BOOL ok = ReadFile(h, out_head, (DWORD)head_cap, &got, NULL);
            CloseHandle(h);
            *out_root = cur;
            *out_head_len = ok ? (size_t)got : 0u;
            return 1;
        }

        // Stop at drive root C:\.
        if (cur_len <= 3u && cur[1] == L':') {
            break;
        }
        wchar_t *last_sep = NULL;
        for (size_t i = 0; i < cur_len; i++) {
            if (cur[i] == L'\\' || cur[i] == L'/') last_sep = cur + i;
        }
        if (!last_sep) break;
        if (last_sep == cur + 2 && cur[1] == L':') {
            cur[3] = L'\0';
            cur_len = 3u;
        } else if (last_sep == cur) {
            break;
        } else {
            *last_sep = L'\0';
            cur_len = (size_t)(last_sep - cur);
        }
    }
    free(cur);
    return 0;
}

static int git_is_stale(uint64_t job_id) {
    AcquireSRWLockShared(&g_git_job_lock);
    int stale = (g_git_latest_id != job_id);
    ReleaseSRWLockShared(&g_git_job_lock);
    return stale;
}

static DWORD WINAPI git_worker_proc(LPVOID param) {
    GitJobArgs *args = (GitJobArgs *)param;
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    if (git_is_stale(args->job_id)) {
        SetThreadErrorMode(old_mode, NULL);
        free(args->dir_utf8);
        free(args);
        return 0;
    }

    wchar_t *wdir = utf8_to_wide_alloc(args->dir_utf8, args->dir_len, 0);
    wchar_t *wroot = NULL;
    uint8_t head_buf[256];
    size_t head_len = 0;
    int in_repo = 0;
    uint8_t *root_utf8 = NULL;
    size_t root_len = 0;
    uint8_t *porc_utf8 = NULL;
    size_t porc_len = 0;

    if (wdir && find_git_root_w(wdir, &wroot, head_buf, sizeof(head_buf), &head_len)) {
        in_repo = 1;
        int wroot_len = (int)wcslen(wroot);
        int need = wide_to_utf8(wroot, wroot_len, NULL, 0);
        if (need > 0) {
            root_utf8 = (uint8_t *)malloc((size_t)need);
            if (root_utf8) {
                wide_to_utf8(wroot, wroot_len, root_utf8, need);
                root_len = (size_t)need;
            }
        }
        if (root_utf8 && !git_is_stale(args->job_id)) {
            size_t porc_cap = 262144u;
            uint8_t *tmp_porc = (uint8_t *)malloc(porc_cap);
            if (tmp_porc) {
                uint64_t got_len = 0;
                if (explorer_win_run_git_status(root_utf8, root_len, tmp_porc, porc_cap, &got_len) == 0 && got_len > 0) {
                    porc_utf8 = tmp_porc;
                    porc_len = (size_t)got_len;
                } else {
                    free(tmp_porc);
                }
            }
        }
    }
    free(wroot);
    free(wdir);
    SetThreadErrorMode(old_mode, NULL);

    uint8_t *head_copy = NULL;
    if (in_repo && head_len > 0) {
        head_copy = (uint8_t *)malloc(head_len);
        if (head_copy) {
            memcpy(head_copy, head_buf, head_len);
        } else {
            head_len = 0;
        }
    }

    AcquireSRWLockExclusive(&g_git_job_lock);
    if (g_git_latest_id == args->job_id) {
        clear_git_done_locked();
        g_git_done.valid = 1;
        g_git_done.job_id = args->job_id;
        g_git_done.in_repo = in_repo;
        g_git_done.dir_utf8 = args->dir_utf8;
        g_git_done.dir_len = args->dir_len;
        args->dir_utf8 = NULL;
        g_git_done.root_utf8 = root_utf8;
        g_git_done.root_len = root_len;
        root_utf8 = NULL;
        g_git_done.head_utf8 = head_copy;
        g_git_done.head_len = head_len;
        head_copy = NULL;
        g_git_done.porc_utf8 = porc_utf8;
        g_git_done.porc_len = porc_len;
        porc_utf8 = NULL;
    }
    ReleaseSRWLockExclusive(&g_git_job_lock);

    free(args->dir_utf8);
    free(args);
    free(root_utf8);
    free(head_copy);
    free(porc_utf8);
    notify_job_done();
    return 0;
}

uint64_t explorer_win_job_start_git_status(const uint8_t *dir_utf8, size_t dir_len) {
    if (!dir_utf8 || dir_len == 0) {
        return 0ULL;
    }
    GitJobArgs *args = (GitJobArgs *)calloc(1, sizeof(GitJobArgs));
    if (!args) return 0ULL;
    args->dir_utf8 = (uint8_t *)malloc(dir_len);
    if (!args->dir_utf8) {
        free(args);
        return 0ULL;
    }
    memcpy(args->dir_utf8, dir_utf8, dir_len);
    args->dir_len = dir_len;

    uint64_t job_id = alloc_job_id();
    args->job_id = job_id;

    AcquireSRWLockExclusive(&g_git_job_lock);
    g_git_latest_id = job_id;
    clear_git_done_locked();
    ReleaseSRWLockExclusive(&g_git_job_lock);

    HANDLE ht = CreateThread(NULL, 0, git_worker_proc, args, 0, NULL);
    if (!ht) {
        free(args->dir_utf8);
        free(args);
        return 0ULL;
    }
    CloseHandle(ht);
    return job_id;
}

// --- Slot C: Folder Sizes worker ---

typedef struct SizeJobItemOut {
    uint8_t *path_utf8;
    size_t path_len;
    uint64_t bytes;
    uint64_t files;
    uint32_t truncated;
} SizeJobItemOut;

typedef struct SizeJobArgs {
    uint64_t job_id;
    uint8_t *dir_utf8;
    size_t dir_len;
    uint8_t **folder_utf8;
    size_t *folder_len;
    uint64_t count;
    uint64_t max_entries;
} SizeJobArgs;

typedef struct SizeJobDoneBuf {
    int valid;
    uint64_t job_id;
    uint8_t *dir_utf8;
    size_t dir_len;
    SizeJobItemOut *items;
    uint64_t count;
} SizeJobDoneBuf;

static SRWLOCK g_size_job_lock = SRWLOCK_INIT;
static uint64_t g_size_latest_id = 0ULL;
static uint64_t g_size_cancelled_id = 0ULL;
static JobProgressSnap g_size_active = {0};
static SizeJobDoneBuf g_size_done = {0};

static void clear_size_done_locked(void) {
    free(g_size_done.dir_utf8);
    if (g_size_done.items) {
        for (uint64_t i = 0; i < g_size_done.count; i++) {
            free(g_size_done.items[i].path_utf8);
        }
        free(g_size_done.items);
    }
    memset(&g_size_done, 0, sizeof(g_size_done));
}

static void free_size_job_args(SizeJobArgs *args) {
    if (!args) return;
    free(args->dir_utf8);
    if (args->folder_utf8) {
        for (uint64_t i = 0; i < args->count; i++) {
            free(args->folder_utf8[i]);
        }
        free(args->folder_utf8);
    }
    free(args->folder_len);
    free(args);
}

static int size_job_should_stop(uint64_t job_id) {
    AcquireSRWLockShared(&g_size_job_lock);
    int stop = (g_size_latest_id != job_id || g_size_cancelled_id == job_id);
    ReleaseSRWLockShared(&g_size_job_lock);
    return stop;
}

static void calc_single_folder_size_w(
    const wchar_t *root,
    uint64_t max_entries,
    uint64_t job_id,
    uint64_t *out_bytes,
    uint64_t *out_files,
    uint32_t *out_trunc,
    int *out_stopped
) {
    *out_bytes = 0;
    *out_files = 0;
    *out_trunc = 0;
    *out_stopped = 0;

    uint64_t limit = (max_entries == 0ULL) ? 25000ULL : max_entries;
    size_t cap = 64u;
    size_t q_len = 0u;
    size_t q_idx = 0u;
    wchar_t **queue = (wchar_t **)malloc(cap * sizeof(wchar_t *));
    if (!queue) return;

    size_t rlen = wcslen(root);
    wchar_t *rcopy = (wchar_t *)malloc((rlen + 1u) * sizeof(wchar_t));
    if (!rcopy) {
        free(queue);
        return;
    }
    memcpy(rcopy, root, (rlen + 1u) * sizeof(wchar_t));
    queue[q_len++] = rcopy;

    uint64_t seen = 0;
    uint64_t bytes = 0;
    uint64_t files = 0;

    while (q_idx < q_len) {
        if (size_job_should_stop(job_id)) {
            *out_stopped = 1;
            break;
        }
        wchar_t *cur = queue[q_idx++];
        wchar_t *pattern = join_wide_alloc(cur, L"*");
        if (!pattern) {
            continue;
        }
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileExW(
            pattern,
            FindExInfoBasic,
            &fd,
            FindExSearchNameMatch,
            NULL,
            FIND_FIRST_EX_LARGE_FETCH
        );
        free(pattern);
        if (h == INVALID_HANDLE_VALUE) {
            continue;
        }
        do {
            const wchar_t *name = fd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            seen++;
            if (seen > limit) {
                *out_trunc = 1u;
                break;
            }
            if ((seen & 63ULL) == 0ULL && size_job_should_stop(job_id)) {
                *out_stopped = 1;
                break;
            }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                    wchar_t *child = join_wide_alloc(cur, name);
                    if (child) {
                        if (q_len >= cap) {
                            size_t next_cap = cap * 2u;
                            wchar_t **nq = (wchar_t **)realloc(queue, next_cap * sizeof(wchar_t *));
                            if (nq) {
                                queue = nq;
                                cap = next_cap;
                                queue[q_len++] = child;
                            } else {
                                free(child);
                            }
                        } else {
                            queue[q_len++] = child;
                        }
                    }
                }
            } else {
                files++;
                bytes += ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (*out_trunc || *out_stopped) {
            break;
        }
    }

    for (size_t i = 0; i < q_len; i++) {
        free(queue[i]);
    }
    free(queue);
    *out_bytes = bytes;
    *out_files = files;
}

static DWORD WINAPI size_worker_proc(LPVOID param) {
    SizeJobArgs *args = (SizeJobArgs *)param;
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);

    SizeJobItemOut *items = (SizeJobItemOut *)calloc((size_t)args->count, sizeof(SizeJobItemOut));
    uint64_t built = 0;
    int stopped = 0;

    if (items) {
        for (uint64_t i = 0; i < args->count; i++) {
            if (size_job_should_stop(args->job_id)) {
                stopped = 1;
                break;
            }
            wchar_t *wfolder = utf8_to_wide_alloc(args->folder_utf8[i], args->folder_len[i], 0);
            uint64_t bytes = 0, files = 0;
            uint32_t trunc = 0;
            if (wfolder) {
                calc_single_folder_size_w(wfolder, args->max_entries, args->job_id, &bytes, &files, &trunc, &stopped);
                free(wfolder);
            }
            if (stopped) {
                break;
            }
            items[built].path_utf8 = args->folder_utf8[i];
            items[built].path_len = args->folder_len[i];
            args->folder_utf8[i] = NULL;
            items[built].bytes = bytes;
            items[built].files = files;
            items[built].truncated = trunc;
            built++;

            AcquireSRWLockExclusive(&g_size_job_lock);
            if (g_size_active.job_id == args->job_id) {
                g_size_active.done = built;
            }
            ReleaseSRWLockExclusive(&g_size_job_lock);
        }
    }

    SetThreadErrorMode(old_mode, NULL);

    AcquireSRWLockExclusive(&g_size_job_lock);
    if (g_size_active.job_id == args->job_id) {
        g_size_active.running = 0;
        g_size_active.finished = 1;
        g_size_active.cancelled = stopped;
    }
    if (!stopped && g_size_latest_id == args->job_id) {
        clear_size_done_locked();
        g_size_done.valid = 1;
        g_size_done.job_id = args->job_id;
        g_size_done.dir_utf8 = args->dir_utf8;
        g_size_done.dir_len = args->dir_len;
        args->dir_utf8 = NULL;
        g_size_done.items = items;
        g_size_done.count = built;
        items = NULL;
    }
    ReleaseSRWLockExclusive(&g_size_job_lock);

    if (items) {
        for (uint64_t i = 0; i < built; i++) {
            free(items[i].path_utf8);
        }
        free(items);
    }
    free_size_job_args(args);
    notify_job_done();
    return 0;
}

// packed_folders format: [u32 path_len][path]...
uint64_t explorer_win_job_start_folder_sizes(
    const uint8_t *dir_utf8,
    size_t dir_len,
    const uint8_t *packed_folders,
    size_t packed_len,
    uint64_t max_entries
) {
    if (!dir_utf8 || dir_len == 0 || !packed_folders || packed_len == 0) {
        return 0ULL;
    }
    size_t pos = 0;
    uint64_t count = 0;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed_folders + pos);
        pos += 4;
        if (pos + plen > packed_len) return 0ULL;
        if (plen > 0) count++;
        pos += plen;
    }
    if (count == 0) return 0ULL;

    SizeJobArgs *args = (SizeJobArgs *)calloc(1, sizeof(SizeJobArgs));
    if (!args) return 0ULL;
    args->dir_utf8 = (uint8_t *)malloc(dir_len);
    args->folder_utf8 = (uint8_t **)calloc((size_t)count, sizeof(uint8_t *));
    args->folder_len = (size_t *)calloc((size_t)count, sizeof(size_t));
    if (!args->dir_utf8 || !args->folder_utf8 || !args->folder_len) {
        free_size_job_args(args);
        return 0ULL;
    }
    memcpy(args->dir_utf8, dir_utf8, dir_len);
    args->dir_len = dir_len;
    args->count = count;
    args->max_entries = max_entries;

    pos = 0;
    uint64_t idx = 0;
    while (pos + 4 <= packed_len && idx < count) {
        uint32_t plen = read_u32_le(packed_folders + pos);
        pos += 4;
        if (plen > 0) {
            args->folder_utf8[idx] = (uint8_t *)malloc(plen);
            if (!args->folder_utf8[idx]) {
                free_size_job_args(args);
                return 0ULL;
            }
            memcpy(args->folder_utf8[idx], packed_folders + pos, plen);
            args->folder_len[idx] = plen;
            idx++;
        }
        pos += plen;
    }

    uint64_t job_id = alloc_job_id();
    args->job_id = job_id;

    AcquireSRWLockExclusive(&g_size_job_lock);
    g_size_latest_id = job_id;
    g_size_cancelled_id = 0ULL;
    clear_size_done_locked();
    memset(&g_size_active, 0, sizeof(g_size_active));
    g_size_active.job_id = job_id;
    g_size_active.kind = 4u; // JobKind.FolderSizes
    g_size_active.total = count;
    g_size_active.running = 1;
    ReleaseSRWLockExclusive(&g_size_job_lock);

    HANDLE ht = CreateThread(NULL, 0, size_worker_proc, args, 0, NULL);
    if (!ht) {
        AcquireSRWLockExclusive(&g_size_job_lock);
        g_size_active.running = 0;
        ReleaseSRWLockExclusive(&g_size_job_lock);
        free_size_job_args(args);
        return 0ULL;
    }
    CloseHandle(ht);
    return job_id;
}

void explorer_win_job_cancel(uint64_t job_id) {
    if (job_id == 0ULL) return;

    AcquireSRWLockShared(&g_file_job_lock);
    if (g_file_active.running && g_file_active.job_id == job_id) {
        InterlockedExchange(&g_file_job_cancel, 1);
    }
    ReleaseSRWLockShared(&g_file_job_lock);

    AcquireSRWLockExclusive(&g_size_job_lock);
    if (g_size_latest_id == job_id) {
        g_size_cancelled_id = job_id;
    }
    ReleaseSRWLockExclusive(&g_size_job_lock);

    AcquireSRWLockExclusive(&g_git_job_lock);
    if (g_git_latest_id == job_id) {
        g_git_latest_id = 0ULL;
        clear_git_done_locked();
    }
    ReleaseSRWLockExclusive(&g_git_job_lock);
}

static int32_t pack_progress_snap(
    const JobProgressSnap *snap,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len
) {
    size_t need = 8u + 4u + 4u + (size_t)snap->label_len + 8u + 8u + 8u + 4u + 4u + 4u;
    if (out_len) *out_len = (uint64_t)need;
    if (!out_buf || out_cap < need) {
        return 2;
    }
    size_t pos = 0;
    write_u64_le(out_buf + pos, snap->job_id); pos += 8;
    write_u32_le(out_buf + pos, snap->kind); pos += 4;
    write_u32_le(out_buf + pos, snap->label_len); pos += 4;
    write_bytes_slice(out_buf, &pos, snap->label, snap->label_len);
    write_u64_le(out_buf + pos, snap->done); pos += 8;
    write_u64_le(out_buf + pos, snap->total); pos += 8;
    write_u64_le(out_buf + pos, snap->bytes_done); pos += 8;
    write_u32_le(out_buf + pos, snap->finished ? 1u : 0u); pos += 4;
    write_u32_le(out_buf + pos, snap->cancelled ? 1u : 0u); pos += 4;
    write_u32_le(out_buf + pos, snap->error_code); pos += 4;
    return 0;
}

// Non-blocking progress poll. Checks File Op slot first, then Folder Sizes slot.
// Returns 0 if active progress packed, 1 if idle, 2 if buffer too small.
int32_t explorer_win_job_poll_progress(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0;
    JobProgressSnap snap;
    int found = 0;

    AcquireSRWLockShared(&g_file_job_lock);
    if (g_file_active.running) {
        snap = g_file_active;
        found = 1;
    }
    ReleaseSRWLockShared(&g_file_job_lock);

    if (!found) {
        AcquireSRWLockShared(&g_size_job_lock);
        if (g_size_active.running) {
            snap = g_size_active;
            found = 1;
        }
        ReleaseSRWLockShared(&g_size_job_lock);
    }

    if (!found) {
        return 1;
    }
    return pack_progress_snap(&snap, out_buf, out_cap, out_len);
}

// Non-blocking take of completed File Op progress.
// Returns 0 if copied & cleared, 1 if none, 2 if buffer too small.
int32_t explorer_win_job_take_completed_file_op(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0;
    AcquireSRWLockExclusive(&g_file_job_lock);
    if (!g_file_has_completed) {
        ReleaseSRWLockExclusive(&g_file_job_lock);
        return 1;
    }
    JobProgressSnap snap = g_file_completed;
    int32_t rc = pack_progress_snap(&snap, out_buf, out_cap, out_len);
    if (rc == 0) {
        g_file_has_completed = 0;
    }
    ReleaseSRWLockExclusive(&g_file_job_lock);
    return rc;
}

// Non-blocking take of completed Git job result.
// format: [u64 job_id][u32 in_repo][u32 dir_len][dir][u32 root_len][root][u32 head_len][head][u32 porc_len][porc]
// Returns 0 if copied & cleared, 1 if none, 2 if buffer too small (*out_len = required).
int32_t explorer_win_job_take_completed_git(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0;
    AcquireSRWLockExclusive(&g_git_job_lock);
    if (!g_git_done.valid) {
        ReleaseSRWLockExclusive(&g_git_job_lock);
        return 1;
    }
    size_t need = 8u + 4u
        + 4u + g_git_done.dir_len
        + 4u + g_git_done.root_len
        + 4u + g_git_done.head_len
        + 4u + g_git_done.porc_len;
    if (out_len) *out_len = (uint64_t)need;
    if (!out_buf || out_cap < need) {
        ReleaseSRWLockExclusive(&g_git_job_lock);
        return 2;
    }
    size_t pos = 0;
    write_u64_le(out_buf + pos, g_git_done.job_id); pos += 8;
    write_u32_le(out_buf + pos, g_git_done.in_repo ? 1u : 0u); pos += 4;
    write_u32_le(out_buf + pos, (uint32_t)g_git_done.dir_len); pos += 4;
    write_bytes_slice(out_buf, &pos, g_git_done.dir_utf8, g_git_done.dir_len);
    write_u32_le(out_buf + pos, (uint32_t)g_git_done.root_len); pos += 4;
    write_bytes_slice(out_buf, &pos, g_git_done.root_utf8, g_git_done.root_len);
    write_u32_le(out_buf + pos, (uint32_t)g_git_done.head_len); pos += 4;
    write_bytes_slice(out_buf, &pos, g_git_done.head_utf8, g_git_done.head_len);
    write_u32_le(out_buf + pos, (uint32_t)g_git_done.porc_len); pos += 4;
    write_bytes_slice(out_buf, &pos, g_git_done.porc_utf8, g_git_done.porc_len);
    clear_git_done_locked();
    ReleaseSRWLockExclusive(&g_git_job_lock);
    return 0;
}

// Non-blocking take of completed Folder Sizes result.
// format: [u64 job_id][u32 dir_len][dir][u32 count] ([u32 path_len][path][u64 bytes][u64 files][u32 truncated])*
// Returns 0 if copied & cleared, 1 if none, 2 if buffer too small (*out_len = required).
int32_t explorer_win_job_take_completed_folder_sizes(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0;
    AcquireSRWLockExclusive(&g_size_job_lock);
    if (!g_size_done.valid) {
        ReleaseSRWLockExclusive(&g_size_job_lock);
        return 1;
    }
    size_t need = 8u + 4u + g_size_done.dir_len + 4u;
    for (uint64_t i = 0; i < g_size_done.count; i++) {
        need += 4u + g_size_done.items[i].path_len + 8u + 8u + 4u;
    }
    if (out_len) *out_len = (uint64_t)need;
    if (!out_buf || out_cap < need) {
        ReleaseSRWLockExclusive(&g_size_job_lock);
        return 2;
    }
    size_t pos = 0;
    write_u64_le(out_buf + pos, g_size_done.job_id); pos += 8;
    write_u32_le(out_buf + pos, (uint32_t)g_size_done.dir_len); pos += 4;
    write_bytes_slice(out_buf, &pos, g_size_done.dir_utf8, g_size_done.dir_len);
    write_u32_le(out_buf + pos, (uint32_t)g_size_done.count); pos += 4;
    for (uint64_t i = 0; i < g_size_done.count; i++) {
        const SizeJobItemOut *it = &g_size_done.items[i];
        write_u32_le(out_buf + pos, (uint32_t)it->path_len); pos += 4;
        write_bytes_slice(out_buf, &pos, it->path_utf8, it->path_len);
        write_u64_le(out_buf + pos, it->bytes); pos += 8;
        write_u64_le(out_buf + pos, it->files); pos += 8;
        write_u32_le(out_buf + pos, it->truncated); pos += 4;
    }
    clear_size_done_locked();
    ReleaseSRWLockExclusive(&g_size_job_lock);
    return 0;
}

// Event-driven wait until any job finishes or timeout_ms elapses (returns 1 if idle, 0 if timed out).
int32_t explorer_win_job_wait_done(uint32_t timeout_ms) {
    AcquireSRWLockExclusive(&g_job_id_lock);
    int idle = 0;
    AcquireSRWLockShared(&g_file_job_lock);
    int file_busy = g_file_active.running;
    ReleaseSRWLockShared(&g_file_job_lock);
    AcquireSRWLockShared(&g_size_job_lock);
    int size_busy = g_size_active.running;
    ReleaseSRWLockShared(&g_size_job_lock);
    int media_busy = media_is_busy_c();
    if (!file_busy && !size_busy && !media_busy) {
        idle = 1;
    } else {
        SleepConditionVariableSRW(&g_job_done_cv, &g_job_id_lock, (DWORD)timeout_ms, 0);
        AcquireSRWLockShared(&g_file_job_lock);
        file_busy = g_file_active.running;
        ReleaseSRWLockShared(&g_file_job_lock);
        AcquireSRWLockShared(&g_size_job_lock);
        size_busy = g_size_active.running;
        ReleaseSRWLockShared(&g_size_job_lock);
        media_busy = media_is_busy_c();
        idle = (!file_busy && !size_busy && !media_busy) ? 1 : 0;
    }
    ReleaseSRWLockExclusive(&g_job_id_lock);
    return idle;
}

// =============================================================================
// Slot D: Persistent STA async media worker thread (WIC + IShellItemImageFactory)
// =============================================================================

static const CLSID EXPLORER_CLSID_WICImagingFactory = {
    0xcacaf262u, 0x9370u, 0x4615u,
    { 0xa1u, 0x3bu, 0x9fu, 0x55u, 0x39u, 0xdau, 0x4cu, 0x0au }
};

static const IID EXPLORER_IID_IWICImagingFactory = {
    0xec5ec8a9u, 0xc395u, 0x4314u,
    { 0x9cu, 0x77u, 0x54u, 0xd7u, 0xa9u, 0x35u, 0xffu, 0x70u }
};

static const WICPixelFormatGUID EXPLORER_GUID_WICPixelFormat32bppRGBA = {
    0xf5c7ad2du, 0x6a8du, 0x43ddu,
    { 0xa7u, 0xa8u, 0xa2u, 0x99u, 0x35u, 0x26u, 0x1au, 0xe9u }
};

#define EXPLORER_MEDIA_QUEUE_CAP 32
#define EXPLORER_MEDIA_DONE_CAP 64

typedef struct MediaReq {
    uint64_t job_id;
    uint64_t gen;
    uint32_t purpose; // 0=Thumbnail, 1=Preview, 2=QuickLook, 3=Preload
    uint32_t priority; // 1=Preview/QuickLook, 2=Preload, 3=Thumbnail
    uint64_t seq;
    uint8_t *path_utf8;
    size_t path_len;
    int64_t modified_s;
    uint32_t max_dim;
    int is_raw;
    int is_shell_only;
    int want_exif;
} MediaReq;

typedef struct MediaDone {
    uint64_t job_id;
    uint64_t gen;
    uint32_t purpose;
    uint8_t *path_utf8;
    size_t path_len;
    int64_t modified_s;
    int ok;
    uint32_t orig_w;
    uint32_t orig_h;
    uint32_t tex_w;
    uint32_t tex_h;
    char fmt[16];
    uint32_t fmt_len;
    uint8_t *exif_buf;
    size_t exif_len;
    uint8_t *rgba_buf;
    size_t rgba_len;
} MediaDone;

static SRWLOCK g_media_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_media_cv = CONDITION_VARIABLE_INIT;
static int g_media_thread_started = 0;
static uint64_t g_media_gen = 1ULL;
static uint64_t g_media_seq = 1ULL;
static MediaReq g_media_queue[EXPLORER_MEDIA_QUEUE_CAP];
static size_t g_media_queue_len = 0;
static MediaDone g_media_done[EXPLORER_MEDIA_DONE_CAP];
static size_t g_media_done_len = 0;
static int g_media_busy = 0;

static int media_is_busy_c(void) {
    AcquireSRWLockShared(&g_media_lock);
    int busy = g_media_busy || (g_media_queue_len > 0);
    ReleaseSRWLockShared(&g_media_lock);
    return busy;
}

static void free_media_req_contents(MediaReq *r) {
    free(r->path_utf8);
    memset(r, 0, sizeof(*r));
}

static void free_media_done_contents(MediaDone *d) {
    free(d->path_utf8);
    free(d->exif_buf);
    free(d->rgba_buf);
    memset(d, 0, sizeof(*d));
}

static uint16_t read_u16_end_c(const uint8_t *b, size_t off, int le) {
    if (le) {
        return (uint16_t)((uint16_t)b[off] | ((uint16_t)b[off + 1] << 8));
    }
    return (uint16_t)(((uint16_t)b[off] << 8) | (uint16_t)b[off + 1]);
}

static uint32_t read_u32_end_c(const uint8_t *b, size_t off, int le) {
    if (le) {
        return (uint32_t)b[off]
            | ((uint32_t)b[off + 1] << 8)
            | ((uint32_t)b[off + 2] << 16)
            | ((uint32_t)b[off + 3] << 24);
    }
    return ((uint32_t)b[off] << 24)
        | ((uint32_t)b[off + 1] << 16)
        | ((uint32_t)b[off + 2] << 8)
        | (uint32_t)b[off + 3];
}

static uint8_t *read_file_slice_c(const wchar_t *wpath, uint64_t offset, size_t max_bytes, size_t *out_len) {
    *out_len = 0;
    if (!wpath || max_bytes == 0 || offset > 0x7FFFFFFFFFFFFFFFULL) {
        return NULL;
    }
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    if (offset > 0ULL) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)offset;
        if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
            CloseHandle(h);
            return NULL;
        }
    }
    uint8_t *buf = (uint8_t *)malloc(max_bytes);
    if (!buf) {
        CloseHandle(h);
        return NULL;
    }
    size_t total = 0;
    while (total < max_bytes) {
        size_t rem = max_bytes - total;
        DWORD chunk = (rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (DWORD)rem;
        DWORD got = 0;
        if (!ReadFile(h, buf + total, chunk, &got, NULL) || got == 0) {
            break;
        }
        total += (size_t)got;
    }
    CloseHandle(h);
    if (total == 0) {
        free(buf);
        return NULL;
    }
    *out_len = total;
    return buf;
}

static int is_jpeg_soi_c(const uint8_t *b, size_t n, size_t off) {
    if (off + 4 > n) return 0;
    if (b[off] != 0xFFu || b[off + 1] != 0xD8u || b[off + 2] != 0xFFu) return 0;
    uint8_t m = b[off + 3];
    return (m == 0xE0u || m == 0xE1u || m == 0xDBu || m == 0xC0u || m == 0xC4u || m == 0xFEu);
}

static uint16_t parse_tiff_orientation_c(const uint8_t *b, size_t n) {
    const uint8_t *tiff = b;
    size_t tn = n;
    if (n >= 4 && b[0] == 0xFFu && b[1] == 0xD8u) {
        size_t p = 2;
        int found = 0;
        while (p + 4 <= n) {
            if (b[p] != 0xFFu) break;
            while (p < n && b[p] == 0xFFu) p++;
            if (p >= n) break;
            uint8_t m = b[p++];
            if (m == 0xDAu || m == 0xD9u) break;
            if (m == 0x01u || (m >= 0xD0u && m <= 0xD8u)) continue;
            if (p + 2 > n) break;
            size_t slen = ((size_t)b[p] << 8) | (size_t)b[p + 1];
            if (slen < 2 || p + slen > n) break;
            if (m == 0xE1u && slen >= 16 && memcmp(b + p + 2, "Exif\0\0", 6) == 0) {
                tiff = b + p + 8;
                tn = slen - 8;
                found = 1;
                break;
            }
            p += slen;
        }
        if (!found) return 1u;
    }
    if (tn < 8) return 1u;
    int le = 0;
    if (tiff[0] == 0x49u && tiff[1] == 0x49u) le = 1;
    else if (tiff[0] == 0x4Du && tiff[1] == 0x4Du) le = 0;
    else return 1u;
    if (read_u16_end_c(tiff, 2, le) != 0x002Au) return 1u;
    size_t off = (size_t)read_u32_end_c(tiff, 4, le);
    if (off == 0 || off + 2 > tn) return 1u;
    uint16_t count = read_u16_end_c(tiff, off, le);
    if (count > 512u) return 1u;
    for (uint16_t i = 0; i < count; i++) {
        size_t ent = off + 2 + (size_t)i * 12u;
        if (ent + 12 > tn) break;
        uint16_t tag = read_u16_end_c(tiff, ent, le);
        if (tag == 0x0112u) {
            uint16_t ftype = read_u16_end_c(tiff, ent + 2, le);
            uint16_t o = (ftype == 3u) ? read_u16_end_c(tiff, ent + 8, le)
                                       : (uint16_t)read_u32_end_c(tiff, ent + 8, le);
            if (o >= 1u && o <= 8u) return o;
        }
    }
    return 1u;
}

static int find_tiff_largest_jpeg_c(
    const uint8_t *hdr,
    size_t hn,
    uint64_t file_size,
    uint64_t *out_off,
    uint64_t *out_len,
    uint16_t *out_orient
) {
    *out_off = 0;
    *out_len = 0;
    *out_orient = 1u;
    if (hn < 8) return 0;
    int le = 0;
    if (hdr[0] == 0x49u && hdr[1] == 0x49u) le = 1;
    else if (hdr[0] == 0x4Du && hdr[1] == 0x4Du) le = 0;
    else return 0;
    if (read_u16_end_c(hdr, 2, le) != 0x002Au) return 0;

    uint64_t bound = (file_size > 0ULL) ? file_size : (uint64_t)hn;
    uint64_t queue[64];
    uint64_t visited[64];
    size_t q_len = 0, q_idx = 0, v_len = 0;
    queue[q_len++] = (uint64_t)read_u32_end_c(hdr, 4, le);
    int found_orient = 0;
    uint64_t best_off = 0, best_len = 0;
    const uint64_t max_jpg = 12ULL * 1024ULL * 1024ULL;

    while (q_idx < q_len && v_len < 64) {
        uint64_t off = queue[q_idx++];
        if (off == 0 || off + 2 > (uint64_t)hn) continue;
        int seen = 0;
        for (size_t k = 0; k < v_len; k++) {
            if (visited[k] == off) { seen = 1; break; }
        }
        if (seen) continue;
        visited[v_len++] = off;

        uint16_t count = read_u16_end_c(hdr, (size_t)off, le);
        if (count == 0 || count > 512u) continue;

        uint64_t joff = 0, jlen = 0, soff = 0, slen = 0;
        uint16_t comp = 0;
        for (uint16_t i = 0; i < count; i++) {
            size_t ent = (size_t)off + 2 + (size_t)i * 12u;
            if (ent + 12 > hn) break;
            uint16_t tag = read_u16_end_c(hdr, ent, le);
            uint16_t ftype = read_u16_end_c(hdr, ent + 2, le);
            uint32_t fcount = read_u32_end_c(hdr, ent + 4, le);
            if (tag == 0x0112u && !found_orient && fcount >= 1u) {
                uint16_t o = (ftype == 3u) ? read_u16_end_c(hdr, ent + 8, le)
                                           : (uint16_t)read_u32_end_c(hdr, ent + 8, le);
                if (o >= 1u && o <= 8u) { *out_orient = o; found_orient = 1; }
            } else if (tag == 0x0103u && fcount >= 1u) {
                comp = (ftype == 3u) ? read_u16_end_c(hdr, ent + 8, le)
                                     : (uint16_t)read_u32_end_c(hdr, ent + 8, le);
            } else if (tag == 0x0201u && fcount == 1u) {
                joff = (ftype == 3u) ? (uint64_t)read_u16_end_c(hdr, ent + 8, le)
                                     : (uint64_t)read_u32_end_c(hdr, ent + 8, le);
            } else if (tag == 0x0202u && fcount == 1u) {
                jlen = (ftype == 3u) ? (uint64_t)read_u16_end_c(hdr, ent + 8, le)
                                     : (uint64_t)read_u32_end_c(hdr, ent + 8, le);
            } else if (tag == 0x0111u && fcount >= 1u) {
                if (fcount == 1u) {
                    soff = (ftype == 3u) ? (uint64_t)read_u16_end_c(hdr, ent + 8, le)
                                         : (uint64_t)read_u32_end_c(hdr, ent + 8, le);
                } else {
                    size_t ao = (size_t)read_u32_end_c(hdr, ent + 8, le);
                    if ((ftype == 4u || ftype == 13u) && ao + 4 <= hn) soff = read_u32_end_c(hdr, ao, le);
                    else if (ftype == 3u && ao + 2 <= hn) soff = read_u16_end_c(hdr, ao, le);
                }
            } else if (tag == 0x0117u && fcount >= 1u) {
                if (fcount == 1u) {
                    slen = (ftype == 3u) ? (uint64_t)read_u16_end_c(hdr, ent + 8, le)
                                         : (uint64_t)read_u32_end_c(hdr, ent + 8, le);
                } else {
                    size_t ao = (size_t)read_u32_end_c(hdr, ent + 8, le);
                    if ((ftype == 4u || ftype == 13u) && ao + 4 <= hn) slen = read_u32_end_c(hdr, ao, le);
                    else if (ftype == 3u && ao + 2 <= hn) slen = read_u16_end_c(hdr, ao, le);
                }
            } else if (tag == 0x014Au) {
                if (fcount == 1u && q_len < 64) {
                    uint64_t sub = (uint64_t)read_u32_end_c(hdr, ent + 8, le);
                    if (sub != 0) queue[q_len++] = sub;
                } else if (fcount > 1u && fcount <= 32u && (ftype == 4u || ftype == 13u)) {
                    size_t ao = (size_t)read_u32_end_c(hdr, ent + 8, le);
                    if (ao <= hn && (size_t)fcount * 4 <= hn - ao) {
                        for (uint32_t k = 0; k < fcount && q_len < 64; k++) {
                            uint64_t sub = (uint64_t)read_u32_end_c(hdr, ao + (size_t)k * 4, le);
                            if (sub != 0) queue[q_len++] = sub;
                        }
                    }
                }
            }
        }
        if (joff > 0 && jlen >= 16 && jlen <= max_jpg && joff < bound && jlen <= bound - joff) {
            if (jlen > best_len) { best_off = joff; best_len = jlen; }
        }
        int looks_jpg = (comp == 6u || comp == 7u || (soff < hn && is_jpeg_soi_c(hdr, hn, (size_t)soff)));
        if (looks_jpg && soff > 0 && slen >= 16 && slen <= max_jpg && soff < bound && slen <= bound - soff) {
            if (slen > best_len) { best_off = soff; best_len = slen; }
        }
        size_t next_pos = (size_t)off + 2 + (size_t)count * 12u;
        if (next_pos + 4 <= hn && q_len < 64) {
            uint64_t next_ifd = (uint64_t)read_u32_end_c(hdr, next_pos, le);
            if (next_ifd != 0) queue[q_len++] = next_ifd;
        }
    }
    if (best_len == 0) return 0;
    *out_off = best_off;
    *out_len = best_len;
    return 1;
}

static int find_jpeg_end_c(const uint8_t *b, size_t n, size_t start, size_t *out_end) {
    if (!is_jpeg_soi_c(b, n, start)) return 0;
    size_t p = start + 2;
    while (p + 1 < n) {
        if (b[p] != 0xFFu) return 0;
        while (p < n && b[p] == 0xFFu) p++;
        if (p >= n) return 0;
        uint8_t m = b[p++];
        if (m == 0xD9u) { *out_end = p; return 1; }
        if (m == 0xDAu) {
            if (p + 2 > n) return 0;
            size_t slen = ((size_t)b[p] << 8) | (size_t)b[p + 1];
            if (slen < 2 || p + slen > n) return 0;
            p += slen;
            while (p + 1 < n) {
                if (b[p] == 0xFFu) {
                    uint8_t nb = b[p + 1];
                    if (nb == 0xD9u) { *out_end = p + 2; return 1; }
                    if (nb == 0x00u || nb == 0xFFu || (nb >= 0xD0u && nb <= 0xD7u)) {
                        p += (nb == 0xFFu) ? 1u : 2u;
                        continue;
                    }
                    return 0;
                }
                p++;
            }
            return 0;
        }
        if (m == 0x01u || (m >= 0xD0u && m <= 0xD8u)) continue;
        if (p + 2 > n) return 0;
        size_t slen = ((size_t)b[p] << 8) | (size_t)b[p + 1];
        if (slen < 2 || p + slen > n) return 0;
        p += slen;
    }
    return 0;
}

static int scan_largest_jpeg_c(const uint8_t *b, size_t n, size_t *out_start, size_t *out_len) {
    size_t best_s = 0, best_l = 0;
    size_t i = 0;
    while (i + 4 <= n) {
        if (is_jpeg_soi_c(b, n, i)) {
            size_t end_p = 0;
            if (find_jpeg_end_c(b, n, i, &end_p)) {
                size_t len = end_p - i;
                if (len > best_l) { best_s = i; best_l = len; }
                i = end_p;
                continue;
            }
        }
        i++;
    }
    if (best_l == 0) return 0;
    *out_start = best_s;
    *out_len = best_l;
    return 1;
}

static uint8_t *apply_orientation_c(
    uint32_t w,
    uint32_t h,
    uint8_t *src,
    uint16_t orient,
    uint32_t *out_w,
    uint32_t *out_h
) {
    *out_w = w;
    *out_h = h;
    if (!src || w == 0 || h == 0 || (orient != 3u && orient != 6u && orient != 8u)) {
        return src;
    }
    size_t total = (size_t)w * (size_t)h * 4u;
    uint8_t *dst = (uint8_t *)malloc(total);
    if (!dst) return src;
    if (orient == 3u) {
        for (uint32_t y = 0; y < h; y++) {
            uint32_t dy = h - 1u - y;
            for (uint32_t x = 0; x < w; x++) {
                uint32_t dx = w - 1u - x;
                memcpy(dst + ((size_t)dy * w + dx) * 4u, src + ((size_t)y * w + x) * 4u, 4u);
            }
        }
    } else if (orient == 6u) {
        uint32_t dw = h;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t dx = h - 1u - y;
            for (uint32_t x = 0; x < w; x++) {
                uint32_t dy = x;
                memcpy(dst + ((size_t)dy * dw + dx) * 4u, src + ((size_t)y * w + x) * 4u, 4u);
            }
        }
        *out_w = h;
        *out_h = w;
    } else {
        uint32_t dw = h;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t dx = y;
            for (uint32_t x = 0; x < w; x++) {
                uint32_t dy = w - 1u - x;
                memcpy(dst + ((size_t)dy * dw + dx) * 4u, src + ((size_t)y * w + x) * 4u, 4u);
            }
        }
        *out_w = h;
        *out_h = w;
    }
    free(src);
    return dst;
}

static int decode_wic_decoder_c(
    IWICImagingFactory *wic,
    IWICBitmapDecoder *decoder,
    uint32_t max_dim,
    uint16_t orient,
    uint32_t *out_orig_w,
    uint32_t *out_orig_h,
    uint32_t *out_tex_w,
    uint32_t *out_tex_h,
    uint8_t **out_rgba,
    size_t *out_rgba_len
) {
    *out_orig_w = 0; *out_orig_h = 0;
    *out_tex_w = 0; *out_tex_h = 0;
    *out_rgba = NULL; *out_rgba_len = 0;
    if (!wic || !decoder) return 0;

    int ok = 0;
    IWICBitmapFrameDecode *frame = NULL;
    IWICBitmapScaler *scaler = NULL;
    IWICFormatConverter *conv = NULL;
    uint8_t *rgba = NULL;

    HRESULT hr = decoder->lpVtbl->GetFrame(decoder, 0, &frame);
    if (FAILED(hr) || !frame) goto done;

    UINT fw = 0, fh = 0;
    hr = frame->lpVtbl->GetSize(frame, &fw, &fh);
    if (FAILED(hr) || fw == 0 || fh == 0 || fw > 32768u || fh > 32768u) goto done;

    UINT dst_w = fw, dst_h = fh;
    IWICBitmapSource *src = (IWICBitmapSource *)frame;
    if (max_dim > 0u && (fw > max_dim || fh > max_dim)) {
        double sx = (double)max_dim / (double)fw;
        double sy = (double)max_dim / (double)fh;
        double sc = (sx < sy) ? sx : sy;
        dst_w = (UINT)((double)fw * sc);
        dst_h = (UINT)((double)fh * sc);
        if (dst_w < 1u) dst_w = 1u;
        if (dst_h < 1u) dst_h = 1u;
        hr = wic->lpVtbl->CreateBitmapScaler(wic, &scaler);
        if (SUCCEEDED(hr) && scaler) {
            hr = scaler->lpVtbl->Initialize(scaler, src, dst_w, dst_h, WICBitmapInterpolationModeFant);
            if (SUCCEEDED(hr)) {
                src = (IWICBitmapSource *)scaler;
            } else {
                dst_w = fw; dst_h = fh;
            }
        } else {
            dst_w = fw; dst_h = fh;
        }
    }

    hr = wic->lpVtbl->CreateFormatConverter(wic, &conv);
    if (FAILED(hr) || !conv) goto done;
    hr = conv->lpVtbl->Initialize(
        conv,
        src,
        &EXPLORER_GUID_WICPixelFormat32bppRGBA,
        WICBitmapDitherTypeNone,
        NULL,
        0.0,
        WICBitmapPaletteTypeCustom
    );
    if (FAILED(hr)) goto done;

    if ((uint64_t)dst_w * (uint64_t)dst_h > 16ULL * 1024ULL * 1024ULL) goto done;
    size_t stride = (size_t)dst_w * 4u;
    size_t buf_len = stride * (size_t)dst_h;
    rgba = (uint8_t *)malloc(buf_len);
    if (!rgba) goto done;

    hr = conv->lpVtbl->CopyPixels(conv, NULL, (UINT)stride, (UINT)buf_len, rgba);
    if (FAILED(hr)) {
        free(rgba);
        rgba = NULL;
        goto done;
    }

    uint32_t final_w = dst_w, final_h = dst_h;
    rgba = apply_orientation_c(dst_w, dst_h, rgba, orient, &final_w, &final_h);
    int swap = (orient == 6u || orient == 8u);
    *out_orig_w = swap ? (uint32_t)fh : (uint32_t)fw;
    *out_orig_h = swap ? (uint32_t)fw : (uint32_t)fh;
    *out_tex_w = final_w;
    *out_tex_h = final_h;
    *out_rgba = rgba;
    *out_rgba_len = buf_len;
    rgba = NULL;
    ok = 1;

done:
    if (rgba) free(rgba);
    if (conv) conv->lpVtbl->Release(conv);
    if (scaler) scaler->lpVtbl->Release(scaler);
    if (frame) frame->lpVtbl->Release(frame);
    return ok;
}

static int decode_wic_bytes_c(
    IWICImagingFactory *wic,
    const uint8_t *data,
    size_t len,
    uint32_t max_dim,
    uint16_t orient,
    uint32_t *out_ow,
    uint32_t *out_oh,
    uint32_t *out_tw,
    uint32_t *out_th,
    uint8_t **out_rgba,
    size_t *out_rgba_len
) {
    if (!wic || !data || len == 0 || len > 0x7FFFFFFFu) return 0;
    IWICStream *stream = NULL;
    IWICBitmapDecoder *decoder = NULL;
    int ok = 0;
    if (SUCCEEDED(wic->lpVtbl->CreateStream(wic, &stream)) && stream) {
        if (SUCCEEDED(stream->lpVtbl->InitializeFromMemory(stream, (WICInProcPointer)data, (DWORD)len))) {
            if (SUCCEEDED(wic->lpVtbl->CreateDecoderFromStream(
                    wic, (IStream *)stream, NULL, WICDecodeMetadataCacheOnDemand, &decoder)) && decoder) {
                ok = decode_wic_decoder_c(wic, decoder, max_dim, orient, out_ow, out_oh, out_tw, out_th, out_rgba, out_rgba_len);
                decoder->lpVtbl->Release(decoder);
            }
        }
        stream->lpVtbl->Release(stream);
    }
    return ok;
}

static int decode_wic_file_c(
    IWICImagingFactory *wic,
    const wchar_t *wpath,
    uint32_t max_dim,
    uint16_t orient,
    uint32_t *out_ow,
    uint32_t *out_oh,
    uint32_t *out_tw,
    uint32_t *out_th,
    uint8_t **out_rgba,
    size_t *out_rgba_len
) {
    if (!wic || !wpath) return 0;
    IWICBitmapDecoder *decoder = NULL;
    int ok = 0;
    if (SUCCEEDED(wic->lpVtbl->CreateDecoderFromFilename(
            wic, wpath, NULL, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &decoder)) && decoder) {
        ok = decode_wic_decoder_c(wic, decoder, max_dim, orient, out_ow, out_oh, out_tw, out_th, out_rgba, out_rgba_len);
        decoder->lpVtbl->Release(decoder);
    }
    return ok;
}

// STA-already-initialized Shell thumbnail extractor (no nested CoInitializeEx).
static int shell_thumb_sta_c(
    const wchar_t *wpath,
    uint32_t max_dim,
    int thumbnail_only,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t **out_rgba,
    size_t *out_rgba_len
) {
    *out_w = 0; *out_h = 0; *out_rgba = NULL; *out_rgba_len = 0;
    if (!wpath || max_dim == 0) return 0;
    if (max_dim > 2048u) max_dim = 2048u;

    int ok = 0;
    IShellItemImageFactory *factory = NULL;
    HBITMAP hbmp = NULL;
    uint8_t *tmp_bgra = NULL;
    uint8_t *out_buf = NULL;

    HRESULT hr = SHCreateItemFromParsingName(
        wpath, NULL, &EXPLORER_IID_IShellItemImageFactory, (void **)&factory);
    if (FAILED(hr) || !factory) goto done;

    SIZE sz;
    sz.cx = (LONG)max_dim;
    sz.cy = (LONG)max_dim;
    hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &hbmp);
    if (FAILED(hr) || !hbmp) {
        hbmp = NULL;
        hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_THUMBNAILONLY, &hbmp);
    }
    if (!thumbnail_only && (FAILED(hr) || !hbmp)) {
        hbmp = NULL;
        hr = factory->lpVtbl->GetImage(factory, sz, SIIGBF_BIGGERSIZEOK, &hbmp);
    }
    if (FAILED(hr) || !hbmp) { hbmp = NULL; goto done; }

    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    if (GetObjectW(hbmp, sizeof(bm), &bm) == 0 || bm.bmWidth <= 0 || bm.bmHeight == 0) goto done;
    uint32_t src_w = (uint32_t)bm.bmWidth;
    uint32_t src_h = (uint32_t)(bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight);
    if (src_w == 0 || src_h == 0 || src_w > 4096u || src_h > 4096u) goto done;

    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = (LONG)src_w;
    bi.bmiHeader.biHeight = -(LONG)src_h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    size_t src_bytes = (size_t)src_w * (size_t)src_h * 4u;
    uint32_t dst_w = src_w, dst_h = src_h;
    int need_scale = (src_w > max_dim || src_h > max_dim);
    if (need_scale) {
        double sx = (double)max_dim / (double)src_w;
        double sy = (double)max_dim / (double)src_h;
        double sc = (sx < sy) ? sx : sy;
        dst_w = (uint32_t)((double)src_w * sc);
        dst_h = (uint32_t)((double)src_h * sc);
        if (dst_w < 1u) dst_w = 1u;
        if (dst_h < 1u) dst_h = 1u;
        tmp_bgra = (uint8_t *)malloc(src_bytes);
        if (!tmp_bgra) goto done;
    }
    size_t dst_bytes = (size_t)dst_w * (size_t)dst_h * 4u;
    out_buf = (uint8_t *)malloc(dst_bytes);
    if (!out_buf) goto done;

    HDC hdc = GetDC(NULL);
    if (!hdc) goto done;
    int lines = GetDIBits(hdc, hbmp, 0, src_h, need_scale ? tmp_bgra : out_buf, &bi, DIB_RGB_COLORS);
    ReleaseDC(NULL, hdc);
    if (lines != (int)src_h) goto done;

    size_t dst_count = (size_t)dst_w * (size_t)dst_h;
    int any_alpha = 0;
    if (need_scale) {
        for (uint32_t y = 0; y < dst_h; y++) {
            uint32_t sy = (uint32_t)(((uint64_t)y * (uint64_t)src_h) / (uint64_t)dst_h);
            for (uint32_t x = 0; x < dst_w; x++) {
                uint32_t sx = (uint32_t)(((uint64_t)x * (uint64_t)src_w) / (uint64_t)dst_w);
                const uint8_t *sp = tmp_bgra + ((size_t)sy * src_w + sx) * 4u;
                uint8_t *dp = out_buf + ((size_t)y * dst_w + x) * 4u;
                dp[0] = sp[2]; dp[1] = sp[1]; dp[2] = sp[0]; dp[3] = sp[3];
                if (sp[3] != 0) any_alpha = 1;
            }
        }
    } else {
        for (size_t i = 0; i < dst_count; i++) {
            uint8_t *p = out_buf + i * 4u;
            uint8_t b = p[0]; p[0] = p[2]; p[2] = b;
            if (p[3] != 0) any_alpha = 1;
        }
    }
    if (!any_alpha) {
        for (size_t i = 0; i < dst_count; i++) {
            out_buf[i * 4u + 3u] = 255u;
        }
    }

    *out_w = dst_w;
    *out_h = dst_h;
    *out_rgba = out_buf;
    *out_rgba_len = dst_bytes;
    out_buf = NULL;
    ok = 1;

done:
    if (out_buf) free(out_buf);
    if (tmp_bgra) free(tmp_bgra);
    if (hbmp) DeleteObject(hbmp);
    if (factory) factory->lpVtbl->Release(factory);
    return ok;
}

static void media_format_from_path(const uint8_t *path, size_t len, int is_raw, char out_fmt[16], uint32_t *out_len) {
    size_t dot = len;
    for (size_t i = 0; i < len; i++) {
        if (path[i] == '.' ) dot = i;
        else if (path[i] == '\\' || path[i] == '/') dot = len;
    }
    if (dot < len && dot + 1 < len) {
        size_t elen = len - (dot + 1);
        if (elen > 8) elen = 8;
        for (size_t i = 0; i < elen; i++) {
            uint8_t c = path[dot + 1 + i];
            if (c >= 'a' && c <= 'z') c = (uint8_t)(c - 32u);
            out_fmt[i] = (char)c;
        }
        out_fmt[elen] = '\0';
        *out_len = (uint32_t)elen;
        return;
    }
    const char *fb = is_raw ? "RAW" : "IMAGE";
    size_t fl = strlen(fb);
    memcpy(out_fmt, fb, fl + 1);
    *out_len = (uint32_t)fl;
}

static DWORD WINAPI media_worker_proc(LPVOID param) {
    (void)param;
    DWORD old_mode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &old_mode);
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    int need_uninit = (hr_co == S_OK || hr_co == S_FALSE);

    IWICImagingFactory *wic = NULL;
    CoCreateInstance(
        &EXPLORER_CLSID_WICImagingFactory,
        NULL,
        CLSCTX_INPROC_SERVER,
        &EXPLORER_IID_IWICImagingFactory,
        (void **)&wic
    );

    for (;;) {
        MediaReq req;
        memset(&req, 0, sizeof(req));
        AcquireSRWLockExclusive(&g_media_lock);
        while (g_media_queue_len == 0) {
            SleepConditionVariableSRW(&g_media_cv, &g_media_lock, INFINITE, 0);
        }
        // Pick highest priority (smallest priority number), oldest seq tie-break.
        size_t best_i = 0;
        for (size_t i = 1; i < g_media_queue_len; i++) {
            if (g_media_queue[i].priority < g_media_queue[best_i].priority
                || (g_media_queue[i].priority == g_media_queue[best_i].priority
                    && g_media_queue[i].seq < g_media_queue[best_i].seq)) {
                best_i = i;
            }
        }
        req = g_media_queue[best_i];
        g_media_queue_len--;
        if (best_i < g_media_queue_len) {
            g_media_queue[best_i] = g_media_queue[g_media_queue_len];
        }
        uint64_t cur_gen = g_media_gen;
        g_media_busy = 1;
        ReleaseSRWLockExclusive(&g_media_lock);

        if (req.gen != cur_gen) {
            free_media_req_contents(&req);
            AcquireSRWLockExclusive(&g_media_lock);
            g_media_busy = 0;
            ReleaseSRWLockExclusive(&g_media_lock);
            notify_job_done();
            continue;
        }

        MediaDone res;
        memset(&res, 0, sizeof(res));
        res.job_id = req.job_id;
        res.gen = req.gen;
        res.purpose = req.purpose;
        res.modified_s = req.modified_s;
        media_format_from_path(req.path_utf8, req.path_len, req.is_raw, res.fmt, &res.fmt_len);

        wchar_t *wpath = utf8_to_wide_alloc(req.path_utf8, req.path_len, 0);
        uint8_t *hdr = NULL;
        size_t hdr_len = 0;
        uint16_t orient = 1u;

        if (wpath) {
            if (!req.is_shell_only && (req.want_exif || req.is_raw || req.purpose != 0u)) {
                size_t want_h = req.is_raw ? (256u * 1024u) : (128u * 1024u);
                hdr = read_file_slice_c(wpath, 0ULL, want_h, &hdr_len);
                if (hdr && hdr_len > 0) {
                    orient = parse_tiff_orientation_c(hdr, hdr_len);
                }
            }

            if (req.purpose == 0u) {
                // Thumbnail: Windows shell cache first (fast for JPG/PNG/MP4/PDF/HEIC/RAW).
                uint32_t sw = 0, sh = 0;
                uint8_t *srgba = NULL;
                size_t sbytes = 0;
                if (shell_thumb_sta_c(wpath, req.max_dim, 1, &sw, &sh, &srgba, &sbytes)) {
                    res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                    res.rgba_buf = srgba; res.rgba_len = sbytes;
                } else if (!req.is_shell_only) {
                    if (req.is_raw) {
                        uint64_t fsz = file_size_w(wpath);
                        uint64_t joff = 0, jlen = 0;
                        uint16_t r_orient = orient;
                        if (hdr && find_tiff_largest_jpeg_c(hdr, hdr_len, fsz, &joff, &jlen, &r_orient)) {
                            size_t got_l = 0;
                            uint8_t *jpg = read_file_slice_c(wpath, joff, (size_t)jlen, &got_l);
                            if (jpg) {
                                res.ok = decode_wic_bytes_c(wic, jpg, got_l, req.max_dim, r_orient,
                                    &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                                free(jpg);
                            }
                        }
                        if (!res.ok) {
                            size_t sc_len = 0;
                            uint8_t *sc = read_file_slice_c(wpath, 0ULL, 4u * 1024u * 1024u, &sc_len);
                            if (sc) {
                                size_t js = 0, jl = 0;
                                if (scan_largest_jpeg_c(sc, sc_len, &js, &jl)) {
                                    res.ok = decode_wic_bytes_c(wic, sc + js, jl, req.max_dim, r_orient,
                                        &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                                }
                                free(sc);
                            }
                        }
                        if (!res.ok && shell_thumb_sta_c(wpath, req.max_dim, 0, &sw, &sh, &srgba, &sbytes)) {
                            res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                            res.rgba_buf = srgba; res.rgba_len = sbytes;
                        }
                    } else {
                        res.ok = decode_wic_file_c(wic, wpath, req.max_dim, orient,
                            &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                        if (!res.ok && shell_thumb_sta_c(wpath, req.max_dim, 0, &sw, &sh, &srgba, &sbytes)) {
                            res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                            res.rgba_buf = srgba; res.rgba_len = sbytes;
                        }
                    }
                }
            } else {
                // Preview / QuickLook / Preload.
                uint32_t sw = 0, sh = 0;
                uint8_t *srgba = NULL;
                size_t sbytes = 0;
                if (req.is_shell_only) {
                    if (shell_thumb_sta_c(wpath, req.max_dim, 1, &sw, &sh, &srgba, &sbytes)) {
                        res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                        res.rgba_buf = srgba; res.rgba_len = sbytes;
                    }
                } else if (req.is_raw) {
                    uint64_t fsz = file_size_w(wpath);
                    uint64_t joff = 0, jlen = 0;
                    uint16_t r_orient = orient;
                    if (hdr && find_tiff_largest_jpeg_c(hdr, hdr_len, fsz, &joff, &jlen, &r_orient)) {
                        size_t got_l = 0;
                        uint8_t *jpg = read_file_slice_c(wpath, joff, (size_t)jlen, &got_l);
                        if (jpg) {
                            res.ok = decode_wic_bytes_c(wic, jpg, got_l, req.max_dim, r_orient,
                                &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                            free(jpg);
                        }
                    }
                    if (!res.ok) {
                        size_t sc_len = 0;
                        uint8_t *sc = read_file_slice_c(wpath, 0ULL, 4u * 1024u * 1024u, &sc_len);
                        if (sc) {
                            size_t js = 0, jl = 0;
                            if (scan_largest_jpeg_c(sc, sc_len, &js, &jl)) {
                                res.ok = decode_wic_bytes_c(wic, sc + js, jl, req.max_dim, r_orient,
                                    &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                            }
                            free(sc);
                        }
                    }
                    if (!res.ok && shell_thumb_sta_c(wpath, req.max_dim, 0, &sw, &sh, &srgba, &sbytes)) {
                        res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                        res.rgba_buf = srgba; res.rgba_len = sbytes;
                    }
                } else {
                    res.ok = decode_wic_file_c(wic, wpath, req.max_dim, orient,
                        &res.orig_w, &res.orig_h, &res.tex_w, &res.tex_h, &res.rgba_buf, &res.rgba_len);
                    if (!res.ok && shell_thumb_sta_c(wpath, req.max_dim, 0, &sw, &sh, &srgba, &sbytes)) {
                        res.ok = 1; res.orig_w = sw; res.orig_h = sh; res.tex_w = sw; res.tex_h = sh;
                        res.rgba_buf = srgba; res.rgba_len = sbytes;
                    }
                }
            }
            free(wpath);
        }

        if (req.want_exif && hdr && hdr_len > 0) {
            size_t cap_e = (hdr_len > 128u * 1024u) ? (128u * 1024u) : hdr_len;
            res.exif_buf = (uint8_t *)malloc(cap_e);
            if (res.exif_buf) {
                memcpy(res.exif_buf, hdr, cap_e);
                res.exif_len = cap_e;
            }
        }
        free(hdr);

        // Transfer path ownership into done item.
        res.path_utf8 = req.path_utf8;
        res.path_len = req.path_len;
        req.path_utf8 = NULL;
        free_media_req_contents(&req);

        AcquireSRWLockExclusive(&g_media_lock);
        if (res.gen == g_media_gen) {
            if (g_media_done_len >= EXPLORER_MEDIA_DONE_CAP) {
                free_media_done_contents(&g_media_done[0]);
                memmove(&g_media_done[0], &g_media_done[1], (EXPLORER_MEDIA_DONE_CAP - 1) * sizeof(MediaDone));
                g_media_done_len = EXPLORER_MEDIA_DONE_CAP - 1;
            }
            g_media_done[g_media_done_len++] = res;
            memset(&res, 0, sizeof(res));
        }
        g_media_busy = 0;
        ReleaseSRWLockExclusive(&g_media_lock);
        free_media_done_contents(&res);
        notify_job_done();
    }

    if (wic) wic->lpVtbl->Release(wic);
    if (need_uninit) CoUninitialize();
    SetThreadErrorMode(old_mode, NULL);
    return 0;
}

static int ensure_media_worker_locked(void) {
    if (g_media_thread_started) return 1;
    HANDLE ht = CreateThread(NULL, 0, media_worker_proc, NULL, 0, NULL);
    if (!ht) return 0;
    CloseHandle(ht);
    g_media_thread_started = 1;
    return 1;
}

static uint32_t media_priority_for_purpose(uint32_t purpose) {
    if (purpose == 1u || purpose == 2u) return 1u; // Preview / QuickLook
    if (purpose == 3u) return 2u;                  // Preload
    return 3u;                                     // Thumbnail
}

int32_t explorer_win_job_enqueue_media(
    uint32_t purpose,
    const uint8_t *path_utf8,
    size_t path_len,
    int64_t modified_s,
    uint32_t max_dim,
    uint32_t is_raw,
    uint32_t is_shell_only,
    uint32_t want_exif,
    uint64_t *out_job_id,
    uint64_t *out_gen
) {
    if (out_job_id) *out_job_id = 0ULL;
    if (out_gen) *out_gen = 0ULL;
    if (!path_utf8 || path_len == 0 || max_dim == 0u || purpose > 3u) {
        return 1;
    }

    uint64_t job_id = alloc_job_id();
    uint32_t prio = media_priority_for_purpose(purpose);

    AcquireSRWLockExclusive(&g_media_lock);
    if (!ensure_media_worker_locked()) {
        ReleaseSRWLockExclusive(&g_media_lock);
        return 1;
    }
    // Deduplicate identical (path, max_dim, purpose).
    for (size_t i = 0; i < g_media_queue_len; i++) {
        if (g_media_queue[i].purpose == purpose
            && g_media_queue[i].max_dim == max_dim
            && g_media_queue[i].path_len == path_len
            && memcmp(g_media_queue[i].path_utf8, path_utf8, path_len) == 0) {
            if (out_job_id) *out_job_id = g_media_queue[i].job_id;
            if (out_gen) *out_gen = g_media_queue[i].gen;
            ReleaseSRWLockExclusive(&g_media_lock);
            return 0;
        }
    }
    uint8_t *pcopy = (uint8_t *)malloc(path_len);
    if (!pcopy) {
        ReleaseSRWLockExclusive(&g_media_lock);
        return 1;
    }
    memcpy(pcopy, path_utf8, path_len);

    if (g_media_queue_len >= EXPLORER_MEDIA_QUEUE_CAP) {
        // Drop lowest-priority oldest item.
        size_t drop_i = 0;
        for (size_t i = 1; i < g_media_queue_len; i++) {
            if (g_media_queue[i].priority > g_media_queue[drop_i].priority
                || (g_media_queue[i].priority == g_media_queue[drop_i].priority
                    && g_media_queue[i].seq < g_media_queue[drop_i].seq)) {
                drop_i = i;
            }
        }
        free_media_req_contents(&g_media_queue[drop_i]);
        g_media_queue_len--;
        if (drop_i < g_media_queue_len) {
            g_media_queue[drop_i] = g_media_queue[g_media_queue_len];
        }
    }

    MediaReq *slot = &g_media_queue[g_media_queue_len++];
    slot->job_id = job_id;
    slot->gen = g_media_gen;
    slot->purpose = purpose;
    slot->priority = prio;
    slot->seq = g_media_seq++;
    slot->path_utf8 = pcopy;
    slot->path_len = path_len;
    slot->modified_s = modified_s;
    slot->max_dim = max_dim;
    slot->is_raw = is_raw ? 1 : 0;
    slot->is_shell_only = is_shell_only ? 1 : 0;
    slot->want_exif = want_exif ? 1 : 0;

    if (out_job_id) *out_job_id = job_id;
    if (out_gen) *out_gen = g_media_gen;
    WakeConditionVariable(&g_media_cv);
    ReleaseSRWLockExclusive(&g_media_lock);
    return 0;
}

uint64_t explorer_win_job_cancel_media(void) {
    AcquireSRWLockExclusive(&g_media_lock);
    g_media_gen++;
    if (g_media_gen == 0ULL) g_media_gen = 1ULL;
    for (size_t i = 0; i < g_media_queue_len; i++) {
        free_media_req_contents(&g_media_queue[i]);
    }
    g_media_queue_len = 0;
    for (size_t i = 0; i < g_media_done_len; i++) {
        free_media_done_contents(&g_media_done[i]);
    }
    g_media_done_len = 0;
    uint64_t new_gen = g_media_gen;
    ReleaseSRWLockExclusive(&g_media_lock);
    return new_gen;
}

// format: [u64 job_id][u64 gen][u32 purpose][u32 path_len][path][i64 modified_s]
//         [u32 ok][u32 ow][u32 oh][u32 tw][u32 th][u32 fmt_len][fmt]
//         [u32 exif_len][exif][u32 rgba_len][rgba]
// Returns 0 ok, 1 empty, 2 buffer too small (*out_len = required).
int32_t explorer_win_job_take_completed_media(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0;
    AcquireSRWLockExclusive(&g_media_lock);
    if (g_media_done_len == 0) {
        ReleaseSRWLockExclusive(&g_media_lock);
        return 1;
    }
    MediaDone *d = &g_media_done[0];
    size_t need = 8u + 8u + 4u + 4u + d->path_len + 8u
        + 4u + 4u + 4u + 4u + 4u
        + 4u + (size_t)d->fmt_len
        + 4u + d->exif_len
        + 4u + d->rgba_len;
    if (out_len) *out_len = (uint64_t)need;
    if (!out_buf || out_cap < need) {
        ReleaseSRWLockExclusive(&g_media_lock);
        return 2;
    }
    size_t pos = 0;
    write_u64_le(out_buf + pos, d->job_id); pos += 8;
    write_u64_le(out_buf + pos, d->gen); pos += 8;
    write_u32_le(out_buf + pos, d->purpose); pos += 4;
    write_u32_le(out_buf + pos, (uint32_t)d->path_len); pos += 4;
    write_bytes_slice(out_buf, &pos, d->path_utf8, d->path_len);
    write_u64_le(out_buf + pos, (uint64_t)d->modified_s); pos += 8;
    write_u32_le(out_buf + pos, d->ok ? 1u : 0u); pos += 4;
    write_u32_le(out_buf + pos, d->orig_w); pos += 4;
    write_u32_le(out_buf + pos, d->orig_h); pos += 4;
    write_u32_le(out_buf + pos, d->tex_w); pos += 4;
    write_u32_le(out_buf + pos, d->tex_h); pos += 4;
    write_u32_le(out_buf + pos, d->fmt_len); pos += 4;
    write_bytes_slice(out_buf, &pos, d->fmt, d->fmt_len);
    write_u32_le(out_buf + pos, (uint32_t)d->exif_len); pos += 4;
    write_bytes_slice(out_buf, &pos, d->exif_buf, d->exif_len);
    write_u32_le(out_buf + pos, (uint32_t)d->rgba_len); pos += 4;
    write_bytes_slice(out_buf, &pos, d->rgba_buf, d->rgba_len);

    free_media_done_contents(d);
    g_media_done_len--;
    if (g_media_done_len > 0) {
        memmove(&g_media_done[0], &g_media_done[1], g_media_done_len * sizeof(MediaDone));
    }
    ReleaseSRWLockExclusive(&g_media_lock);
    return 0;
}

// =============================================================================
// External OLE Drag & Drop (IDropTarget Drop-In + DoDragDrop CF_HDROP Drag-Out)
// =============================================================================

static const IID EXPLORER_IID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u,
    { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
};
static const IID EXPLORER_IID_IDropTarget = {
    0x00000122u, 0x0000u, 0x0000u,
    { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
};
static const IID EXPLORER_IID_IDropSource = {
    0x00000121u, 0x0000u, 0x0000u,
    { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
};
static const IID EXPLORER_IID_IDataObject = {
    0x0000010Eu, 0x0000u, 0x0000u,
    { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
};
static const IID EXPLORER_IID_IEnumFORMATETC = {
    0x00000103u, 0x0000u, 0x0000u,
    { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u }
};

static int guid_eq_c(REFIID a, const IID *b) {
    return a && b && memcmp(a, b, sizeof(IID)) == 0;
}

static int g_ole_init_done = 0;
static int g_ole_need_uninit = 0;
static int g_ole_reg_count = 0;

static void ensure_ole_init_c(void) {
    if (g_ole_init_done) return;
    HRESULT hr = OleInitialize(NULL);
    g_ole_init_done = 1;
    if (hr == S_OK || hr == S_FALSE) {
        g_ole_need_uninit = 1;
    }
}

#define EXPLORER_EXT_DROP_CAP 16

typedef struct ExtDropItem {
    float x;
    float y;
    uint32_t copy_mode;
    uint8_t *packed;
    size_t packed_len;
    uint32_t count;
} ExtDropItem;

static SRWLOCK g_ext_drop_lock = SRWLOCK_INIT;
static volatile LONG g_ext_drop_ready = 0;
static ExtDropItem g_ext_drop_queue[EXPLORER_EXT_DROP_CAP];
static size_t g_ext_drop_len = 0;

static void push_ext_drop_c(float x, float y, uint32_t copy_mode, uint8_t *packed, size_t packed_len, uint32_t count) {
    AcquireSRWLockExclusive(&g_ext_drop_lock);
    if (g_ext_drop_len >= EXPLORER_EXT_DROP_CAP) {
        free(g_ext_drop_queue[0].packed);
        memmove(&g_ext_drop_queue[0], &g_ext_drop_queue[1], (EXPLORER_EXT_DROP_CAP - 1) * sizeof(ExtDropItem));
        g_ext_drop_len = EXPLORER_EXT_DROP_CAP - 1;
    }
    ExtDropItem *it = &g_ext_drop_queue[g_ext_drop_len++];
    it->x = x;
    it->y = y;
    it->copy_mode = copy_mode;
    it->packed = packed;
    it->packed_len = packed_len;
    it->count = count;
    InterlockedExchange(&g_ext_drop_ready, 1);
    ReleaseSRWLockExclusive(&g_ext_drop_lock);
}

static uint8_t *pack_hdrop_utf8_c(HDROP hdrop, size_t *out_len, uint32_t *out_count) {
    *out_len = 0;
    *out_count = 0;
    UINT n = DragQueryFileW(hdrop, 0xFFFFFFFFu, NULL, 0);
    if (n == 0) return NULL;
    size_t cap = 512u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return NULL;
    size_t pos = 0;
    uint32_t count = 0;
    for (UINT i = 0; i < n; i++) {
        UINT wchars = DragQueryFileW(hdrop, i, NULL, 0);
        if (wchars == 0) continue;
        wchar_t *wbuf = (wchar_t *)malloc(((size_t)wchars + 1u) * sizeof(wchar_t));
        if (!wbuf) continue;
        UINT got = DragQueryFileW(hdrop, i, wbuf, wchars + 1u);
        if (got == 0) { free(wbuf); continue; }
        int u8len = wide_to_utf8(wbuf, (int)got, NULL, 0);
        if (u8len <= 0) { free(wbuf); continue; }
        size_t need = pos + 4u + (size_t)u8len;
        if (need > cap) {
            size_t next_cap = (cap * 2u > need) ? cap * 2u : need + 256u;
            uint8_t *nb = (uint8_t *)realloc(buf, next_cap);
            if (!nb) { free(wbuf); break; }
            buf = nb;
            cap = next_cap;
        }
        write_u32_le(buf + pos, (uint32_t)u8len);
        wide_to_utf8(wbuf, (int)got, buf + pos + 4u, u8len);
        pos += 4u + (size_t)u8len;
        count++;
        free(wbuf);
    }
    if (count == 0) { free(buf); return NULL; }
    *out_len = pos;
    *out_count = count;
    return buf;
}

typedef struct ExplorerDropTarget {
    IDropTarget iface;
    LONG ref;
    HWND hwnd;
    int has_hdrop;
} ExplorerDropTarget;

static HRESULT STDMETHODCALLTYPE dt_QueryInterface(IDropTarget *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (guid_eq_c(riid, &EXPLORER_IID_IUnknown) || guid_eq_c(riid, &EXPLORER_IID_IDropTarget)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dt_AddRef(IDropTarget *self) {
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    return (ULONG)InterlockedIncrement(&dt->ref);
}
static ULONG STDMETHODCALLTYPE dt_Release(IDropTarget *self) {
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    LONG r = InterlockedDecrement(&dt->ref);
    if (r == 0) free(dt);
    return (ULONG)r;
}
static DWORD pick_drop_effect_c(DWORD key_state, DWORD ok_effect) {
    DWORD want = (key_state & MK_CONTROL) ? DROPEFFECT_COPY : DROPEFFECT_MOVE;
    if ((want & ok_effect) != 0) return want;
    if ((DROPEFFECT_COPY & ok_effect) != 0) return DROPEFFECT_COPY;
    if ((DROPEFFECT_MOVE & ok_effect) != 0) return DROPEFFECT_MOVE;
    return DROPEFFECT_NONE;
}
static HRESULT STDMETHODCALLTYPE dt_DragEnter(IDropTarget *self, IDataObject *data, DWORD keys, POINTL pt, DWORD *effect) {
    (void)pt;
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    FORMATETC fmt = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    dt->has_hdrop = (data && data->lpVtbl->QueryGetData(data, &fmt) == S_OK) ? 1 : 0;
    if (effect) {
        *effect = dt->has_hdrop ? pick_drop_effect_c(keys, *effect) : DROPEFFECT_NONE;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dt_DragOver(IDropTarget *self, DWORD keys, POINTL pt, DWORD *effect) {
    (void)pt;
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    if (effect) {
        *effect = dt->has_hdrop ? pick_drop_effect_c(keys, *effect) : DROPEFFECT_NONE;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dt_DragLeave(IDropTarget *self) {
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    dt->has_hdrop = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dt_Drop(IDropTarget *self, IDataObject *data, DWORD keys, POINTL pt, DWORD *effect) {
    ExplorerDropTarget *dt = (ExplorerDropTarget *)self;
    DWORD chosen = DROPEFFECT_NONE;
    if (dt->has_hdrop && data) {
        chosen = effect ? pick_drop_effect_c(keys, *effect) : DROPEFFECT_COPY;
        FORMATETC fmt = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM med;
        memset(&med, 0, sizeof(med));
        if (SUCCEEDED(data->lpVtbl->GetData(data, &fmt, &med)) && med.tymed == TYMED_HGLOBAL && med.hGlobal) {
            HDROP hdrop = (HDROP)GlobalLock(med.hGlobal);
            if (hdrop) {
                size_t plen = 0;
                uint32_t count = 0;
                uint8_t *packed = pack_hdrop_utf8_c(hdrop, &plen, &count);
                GlobalUnlock(med.hGlobal);
                if (packed && count > 0) {
                    POINT cpt;
                    cpt.x = pt.x;
                    cpt.y = pt.y;
                    if (dt->hwnd) ScreenToClient(dt->hwnd, &cpt);
                    uint32_t copy_mode = (chosen == DROPEFFECT_COPY) ? 1u : 0u;
                    push_ext_drop_c((float)cpt.x, (float)cpt.y, copy_mode, packed, plen, count);
                } else {
                    free(packed);
                    chosen = DROPEFFECT_NONE;
                }
            } else {
                chosen = DROPEFFECT_NONE;
            }
            ReleaseStgMedium(&med);
        } else {
            chosen = DROPEFFECT_NONE;
        }
    }
    dt->has_hdrop = 0;
    if (effect) *effect = chosen;
    return S_OK;
}

static IDropTargetVtbl g_dt_vtbl = {
    dt_QueryInterface, dt_AddRef, dt_Release,
    dt_DragEnter, dt_DragOver, dt_DragLeave, dt_Drop
};

static HWND g_reg_hwnd = NULL;
static ExplorerDropTarget *g_reg_dt = NULL;

int32_t explorer_win_register_drop_target(uint64_t hwnd_val) {
    HWND hwnd = (HWND)(uintptr_t)hwnd_val;
    if (!hwnd || !IsWindow(hwnd)) return 0;
    ensure_ole_init_c();
    if (g_reg_hwnd == hwnd && g_reg_dt) return 1;
    if (g_reg_hwnd && g_reg_dt) {
        RevokeDragDrop(g_reg_hwnd);
        g_reg_dt->iface.lpVtbl->Release(&g_reg_dt->iface);
        g_reg_dt = NULL;
        g_reg_hwnd = NULL;
        if (g_ole_reg_count > 0) g_ole_reg_count--;
    }
    ExplorerDropTarget *dt = (ExplorerDropTarget *)calloc(1, sizeof(ExplorerDropTarget));
    if (!dt) return 0;
    dt->iface.lpVtbl = &g_dt_vtbl;
    dt->ref = 1;
    dt->hwnd = hwnd;
    HRESULT hr = RegisterDragDrop(hwnd, &dt->iface);
    if (FAILED(hr)) {
        dt->iface.lpVtbl->Release(&dt->iface);
        return 0;
    }
    g_reg_hwnd = hwnd;
    g_reg_dt = dt;
    g_ole_reg_count++;
    return 1;
}

void explorer_win_revoke_drop_target(uint64_t hwnd_val) {
    HWND hwnd = (HWND)(uintptr_t)hwnd_val;
    if (!hwnd || g_reg_hwnd != hwnd) return;
    RevokeDragDrop(hwnd);
    if (g_reg_dt) {
        g_reg_dt->iface.lpVtbl->Release(&g_reg_dt->iface);
        g_reg_dt = NULL;
    }
    g_reg_hwnd = NULL;
    if (g_ole_reg_count > 0) g_ole_reg_count--;
    if (g_ole_reg_count == 0 && g_ole_need_uninit) {
        OleUninitialize();
        g_ole_need_uninit = 0;
        g_ole_init_done = 0;
    }
}

int32_t explorer_win_has_external_drop(void) {
    return InterlockedCompareExchange(&g_ext_drop_ready, 0, 0) != 0 ? 1 : 0;
}

int32_t explorer_win_poll_external_drop(
    float *out_x,
    float *out_y,
    uint32_t *out_copy,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len,
    uint32_t *out_count
) {
    if (out_x) *out_x = 0.0f;
    if (out_y) *out_y = 0.0f;
    if (out_copy) *out_copy = 0u;
    if (out_len) *out_len = 0ULL;
    if (out_count) *out_count = 0u;
    AcquireSRWLockExclusive(&g_ext_drop_lock);
    if (g_ext_drop_len == 0) {
        InterlockedExchange(&g_ext_drop_ready, 0);
        ReleaseSRWLockExclusive(&g_ext_drop_lock);
        return 1;
    }
    ExtDropItem *it = &g_ext_drop_queue[0];
    if (out_len) *out_len = (uint64_t)it->packed_len;
    if (!out_buf || out_cap < it->packed_len) {
        ReleaseSRWLockExclusive(&g_ext_drop_lock);
        return 2;
    }
    if (out_x) *out_x = it->x;
    if (out_y) *out_y = it->y;
    if (out_copy) *out_copy = it->copy_mode;
    if (out_count) *out_count = it->count;
    if (it->packed_len > 0) memcpy(out_buf, it->packed, it->packed_len);
    free(it->packed);
    g_ext_drop_len--;
    if (g_ext_drop_len > 0) {
        memmove(&g_ext_drop_queue[0], &g_ext_drop_queue[1], g_ext_drop_len * sizeof(ExtDropItem));
    } else {
        InterlockedExchange(&g_ext_drop_ready, 0);
    }
    ReleaseSRWLockExclusive(&g_ext_drop_lock);
    return 0;
}

// --- Drag-Out: IEnumFORMATETC + IDataObject + IDropSource ---

typedef struct ExplorerEnumFmt {
    IEnumFORMATETC iface;
    LONG ref;
    ULONG idx;
} ExplorerEnumFmt;

static HRESULT STDMETHODCALLTYPE ef_QueryInterface(IEnumFORMATETC *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (guid_eq_c(riid, &EXPLORER_IID_IUnknown) || guid_eq_c(riid, &EXPLORER_IID_IEnumFORMATETC)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ef_AddRef(IEnumFORMATETC *self) {
    return (ULONG)InterlockedIncrement(&((ExplorerEnumFmt *)self)->ref);
}
static ULONG STDMETHODCALLTYPE ef_Release(IEnumFORMATETC *self) {
    ExplorerEnumFmt *ef = (ExplorerEnumFmt *)self;
    LONG r = InterlockedDecrement(&ef->ref);
    if (r == 0) free(ef);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE ef_Next(IEnumFORMATETC *self, ULONG celt, FORMATETC *rgelt, ULONG *fetched) {
    ExplorerEnumFmt *ef = (ExplorerEnumFmt *)self;
    ULONG got = 0;
    if (celt > 0 && rgelt && ef->idx == 0) {
        rgelt[0].cfFormat = CF_HDROP;
        rgelt[0].ptd = NULL;
        rgelt[0].dwAspect = DVASPECT_CONTENT;
        rgelt[0].lindex = -1;
        rgelt[0].tymed = TYMED_HGLOBAL;
        ef->idx = 1;
        got = 1;
    }
    if (fetched) *fetched = got;
    return (got == celt) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ef_Skip(IEnumFORMATETC *self, ULONG celt) {
    ExplorerEnumFmt *ef = (ExplorerEnumFmt *)self;
    if (ef->idx == 0 && celt > 0) { ef->idx = 1; return (celt == 1) ? S_OK : S_FALSE; }
    return (celt == 0) ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ef_Reset(IEnumFORMATETC *self) {
    ((ExplorerEnumFmt *)self)->idx = 0;
    return S_OK;
}
static IEnumFORMATETCVtbl g_ef_vtbl;
static HRESULT STDMETHODCALLTYPE ef_Clone(IEnumFORMATETC *self, IEnumFORMATETC **out) {
    if (!out) return E_POINTER;
    ExplorerEnumFmt *c = (ExplorerEnumFmt *)calloc(1, sizeof(ExplorerEnumFmt));
    if (!c) return E_OUTOFMEMORY;
    c->iface.lpVtbl = &g_ef_vtbl;
    c->ref = 1;
    c->idx = ((ExplorerEnumFmt *)self)->idx;
    *out = &c->iface;
    return S_OK;
}
static IEnumFORMATETCVtbl g_ef_vtbl = {
    ef_QueryInterface, ef_AddRef, ef_Release, ef_Next, ef_Skip, ef_Reset, ef_Clone
};

typedef struct ExplorerDataObj {
    IDataObject iface;
    LONG ref;
    HGLOBAL hdrop;
    size_t hdrop_bytes;
} ExplorerDataObj;

static HRESULT STDMETHODCALLTYPE do_QueryInterface(IDataObject *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (guid_eq_c(riid, &EXPLORER_IID_IUnknown) || guid_eq_c(riid, &EXPLORER_IID_IDataObject)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE do_AddRef(IDataObject *self) {
    return (ULONG)InterlockedIncrement(&((ExplorerDataObj *)self)->ref);
}
static ULONG STDMETHODCALLTYPE do_Release(IDataObject *self) {
    ExplorerDataObj *d = (ExplorerDataObj *)self;
    LONG r = InterlockedDecrement(&d->ref);
    if (r == 0) {
        if (d->hdrop) GlobalFree(d->hdrop);
        free(d);
    }
    return (ULONG)r;
}
static int is_hdrop_fmt_c(FORMATETC *fmt) {
    return fmt && fmt->cfFormat == CF_HDROP
        && (fmt->dwAspect & DVASPECT_CONTENT) != 0
        && (fmt->tymed & TYMED_HGLOBAL) != 0;
}
static HRESULT STDMETHODCALLTYPE do_GetData(IDataObject *self, FORMATETC *fmt, STGMEDIUM *med) {
    ExplorerDataObj *d = (ExplorerDataObj *)self;
    if (!med) return E_POINTER;
    if (!is_hdrop_fmt_c(fmt) || !d->hdrop || d->hdrop_bytes == 0) return DV_E_FORMATETC;
    HGLOBAL copy = GlobalAlloc(GMEM_MOVEABLE, d->hdrop_bytes);
    if (!copy) return E_OUTOFMEMORY;
    void *dst = GlobalLock(copy);
    const void *src = GlobalLock(d->hdrop);
    if (!dst || !src) {
        if (dst) GlobalUnlock(copy);
        if (src) GlobalUnlock(d->hdrop);
        GlobalFree(copy);
        return E_OUTOFMEMORY;
    }
    memcpy(dst, src, d->hdrop_bytes);
    GlobalUnlock(d->hdrop);
    GlobalUnlock(copy);
    memset(med, 0, sizeof(*med));
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = copy;
    med->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE do_GetDataHere(IDataObject *self, FORMATETC *fmt, STGMEDIUM *med) {
    (void)self; (void)fmt; (void)med; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE do_QueryGetData(IDataObject *self, FORMATETC *fmt) {
    (void)self; return is_hdrop_fmt_c(fmt) ? S_OK : DV_E_FORMATETC;
}
static HRESULT STDMETHODCALLTYPE do_GetCanonicalFormatEtc(IDataObject *self, FORMATETC *in, FORMATETC *out) {
    (void)self; (void)in; if (out) out->ptd = NULL; return DATA_S_SAMEFORMATETC;
}
static HRESULT STDMETHODCALLTYPE do_SetData(IDataObject *self, FORMATETC *fmt, STGMEDIUM *med, BOOL release) {
    (void)self; (void)fmt; (void)med; (void)release; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE do_EnumFormatEtc(IDataObject *self, DWORD dir, IEnumFORMATETC **out) {
    (void)self;
    if (!out) return E_POINTER;
    if (dir != DATADIR_GET) { *out = NULL; return E_NOTIMPL; }
    ExplorerEnumFmt *ef = (ExplorerEnumFmt *)calloc(1, sizeof(ExplorerEnumFmt));
    if (!ef) return E_OUTOFMEMORY;
    ef->iface.lpVtbl = &g_ef_vtbl;
    ef->ref = 1;
    ef->idx = 0;
    *out = &ef->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE do_DAdvise(IDataObject *self, FORMATETC *fmt, DWORD advf, IAdviseSink *sink, DWORD *conn) {
    (void)self; (void)fmt; (void)advf; (void)sink; (void)conn; return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE do_DUnadvise(IDataObject *self, DWORD conn) {
    (void)self; (void)conn; return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE do_EnumDAdvise(IDataObject *self, IEnumSTATDATA **out) {
    (void)self; if (out) *out = NULL; return OLE_E_ADVISENOTSUPPORTED;
}

static IDataObjectVtbl g_do_vtbl = {
    do_QueryInterface, do_AddRef, do_Release,
    do_GetData, do_GetDataHere, do_QueryGetData, do_GetCanonicalFormatEtc,
    do_SetData, do_EnumFormatEtc, do_DAdvise, do_DUnadvise, do_EnumDAdvise
};

typedef struct ExplorerDropSource {
    IDropSource iface;
    LONG ref;
} ExplorerDropSource;

static HRESULT STDMETHODCALLTYPE ds_QueryInterface(IDropSource *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (guid_eq_c(riid, &EXPLORER_IID_IUnknown) || guid_eq_c(riid, &EXPLORER_IID_IDropSource)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ds_AddRef(IDropSource *self) {
    return (ULONG)InterlockedIncrement(&((ExplorerDropSource *)self)->ref);
}
static ULONG STDMETHODCALLTYPE ds_Release(IDropSource *self) {
    ExplorerDropSource *ds = (ExplorerDropSource *)self;
    LONG r = InterlockedDecrement(&ds->ref);
    if (r == 0) free(ds);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE ds_QueryContinueDrag(IDropSource *self, BOOL esc, DWORD keys) {
    (void)self;
    if (esc) return DRAGDROP_S_CANCEL;
    if ((keys & MK_LBUTTON) == 0) return DRAGDROP_S_DROP;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ds_GiveFeedback(IDropSource *self, DWORD effect) {
    (void)self; (void)effect; return DRAGDROP_S_USEDEFAULTCURSORS;
}

static IDropSourceVtbl g_ds_vtbl = {
    ds_QueryInterface, ds_AddRef, ds_Release, ds_QueryContinueDrag, ds_GiveFeedback
};

// Returns 0 = cancelled/none, 1 = copied, 2 = moved.
uint32_t explorer_win_start_external_drag(const uint8_t *packed, size_t packed_len) {
    if (!packed || packed_len == 0) return 0u;
    size_t pos = 0, total_chars = 1;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos); pos += 4;
        if (pos + plen > packed_len) return 0u;
        if (plen > 0) {
            int need = MultiByteToWideChar(CP_UTF8, 0, (const char *)(packed + pos), (int)plen, NULL, 0);
            if (need <= 0) return 0u;
            total_chars += (size_t)need + 1u;
        }
        pos += plen;
    }
    if (total_chars <= 1) return 0u;

    size_t drop_bytes = sizeof(DROPFILES) + total_chars * sizeof(wchar_t);
    HGLOBAL hdrop = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, drop_bytes);
    if (!hdrop) return 0u;
    DROPFILES *df = (DROPFILES *)GlobalLock(hdrop);
    if (!df) { GlobalFree(hdrop); return 0u; }
    df->pFiles = (DWORD)sizeof(DROPFILES);
    df->fWide = TRUE;
    wchar_t *dst = (wchar_t *)((uint8_t *)df + sizeof(DROPFILES));
    pos = 0;
    size_t wpos = 0;
    while (pos + 4 <= packed_len) {
        uint32_t plen = read_u32_le(packed + pos); pos += 4;
        if (plen > 0) {
            int w = MultiByteToWideChar(CP_UTF8, 0, (const char *)(packed + pos), (int)plen, dst + wpos, (int)(total_chars - wpos));
            if (w <= 0) { GlobalUnlock(hdrop); GlobalFree(hdrop); return 0u; }
            wpos += (size_t)w;
            dst[wpos++] = L'\0';
        }
        pos += plen;
    }
    dst[wpos] = L'\0';
    GlobalUnlock(hdrop);

    ensure_ole_init_c();
    ExplorerDataObj *dobj = (ExplorerDataObj *)calloc(1, sizeof(ExplorerDataObj));
    ExplorerDropSource *dsrc = (ExplorerDropSource *)calloc(1, sizeof(ExplorerDropSource));
    if (!dobj || !dsrc) {
        free(dobj);
        free(dsrc);
        GlobalFree(hdrop);
        return 0u;
    }
    dobj->iface.lpVtbl = &g_do_vtbl;
    dobj->ref = 1;
    dobj->hdrop = hdrop;
    dobj->hdrop_bytes = drop_bytes;
    dsrc->iface.lpVtbl = &g_ds_vtbl;
    dsrc->ref = 1;

    DWORD effect = DROPEFFECT_NONE;
    HRESULT hr = DoDragDrop(&dobj->iface, &dsrc->iface, DROPEFFECT_COPY | DROPEFFECT_MOVE, &effect);
    dsrc->iface.lpVtbl->Release(&dsrc->iface);
    dobj->iface.lpVtbl->Release(&dobj->iface);

    if (hr == DRAGDROP_S_DROP) {
        if ((effect & DROPEFFECT_MOVE) != 0) return 2u;
        if ((effect & DROPEFFECT_COPY) != 0) return 1u;
    }
    return 0u;
}

// =============================================================================
// Zero-UAC HKCU Windows Context Menu (advapi32)
// =============================================================================

static const wchar_t *EXPLORER_DIR_SHELL_KEY = L"Software\\Classes\\Directory\\shell\\BloodExplorer";
static const wchar_t *EXPLORER_DIR_BG_SHELL_KEY = L"Software\\Classes\\Directory\\Background\\shell\\BloodExplorer";

int32_t explorer_win_is_shell_menu_registered(void) {
    HKEY hkey = NULL;
    LONG rc = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Classes\\Directory\\shell\\BloodExplorer\\command",
        0,
        KEY_READ,
        &hkey
    );
    if (rc == ERROR_SUCCESS && hkey) {
        RegCloseKey(hkey);
        return 1;
    }
    return 0;
}

static int32_t write_shell_menu_key_w(const wchar_t *base_key, const wchar_t *exe_path) {
    HKEY hbase = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, base_key, 0, NULL, 0, KEY_WRITE, NULL, &hbase, NULL) != ERROR_SUCCESS) {
        return 1;
    }
    const wchar_t *label = L"Open in Blood-Explorer";
    LONG r1 = RegSetValueExW(hbase, NULL, 0, REG_SZ, (const BYTE *)label, (DWORD)((wcslen(label) + 1u) * sizeof(wchar_t)));

    size_t elen = wcslen(exe_path);
    wchar_t *icon_val = (wchar_t *)malloc((elen + 4u) * sizeof(wchar_t));
    LONG r2 = ERROR_NOT_ENOUGH_MEMORY;
    if (icon_val) {
        memcpy(icon_val, exe_path, elen * sizeof(wchar_t));
        memcpy(icon_val + elen, L",0", 3u * sizeof(wchar_t));
        r2 = RegSetValueExW(hbase, L"Icon", 0, REG_SZ, (const BYTE *)icon_val, (DWORD)((wcslen(icon_val) + 1u) * sizeof(wchar_t)));
        free(icon_val);
    }
    RegCloseKey(hbase);
    if (r1 != ERROR_SUCCESS || r2 != ERROR_SUCCESS) return 1;

    size_t bkl = wcslen(base_key);
    wchar_t *cmd_key = (wchar_t *)malloc((bkl + 10u) * sizeof(wchar_t));
    if (!cmd_key) return 1;
    memcpy(cmd_key, base_key, bkl * sizeof(wchar_t));
    memcpy(cmd_key + bkl, L"\\command", 9u * sizeof(wchar_t));

    HKEY hcmd = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, cmd_key, 0, NULL, 0, KEY_WRITE, NULL, &hcmd, NULL);
    free(cmd_key);
    if (rc != ERROR_SUCCESS) return 1;

    wchar_t *cmd_val = (wchar_t *)malloc((elen + 10u) * sizeof(wchar_t));
    LONG r3 = ERROR_NOT_ENOUGH_MEMORY;
    if (cmd_val) {
        cmd_val[0] = L'"';
        memcpy(cmd_val + 1, exe_path, elen * sizeof(wchar_t));
        memcpy(cmd_val + 1 + elen, L"\" \"%V\"", 7u * sizeof(wchar_t));
        r3 = RegSetValueExW(hcmd, NULL, 0, REG_SZ, (const BYTE *)cmd_val, (DWORD)((wcslen(cmd_val) + 1u) * sizeof(wchar_t)));
        free(cmd_val);
    }
    RegCloseKey(hcmd);
    return (r3 == ERROR_SUCCESS) ? 0 : 1;
}

static int32_t delete_tree_ok_if_missing(const wchar_t *subkey) {
    LONG rc = RegDeleteTreeW(HKEY_CURRENT_USER, subkey);
    return (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) ? 0 : 1;
}

int32_t explorer_win_set_shell_menu(int32_t enable) {
    if (!enable) {
        int32_t a = delete_tree_ok_if_missing(EXPLORER_DIR_SHELL_KEY);
        int32_t b = delete_tree_ok_if_missing(EXPLORER_DIR_BG_SHELL_KEY);
        return (a == 0 && b == 0) ? 0 : 1;
    }
    wchar_t exe[MAX_PATH];
    DWORD got = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (got == 0 || got >= MAX_PATH) return 1;
    exe[got] = L'\0';
    if (write_shell_menu_key_w(EXPLORER_DIR_SHELL_KEY, exe) != 0) return 1;
    if (write_shell_menu_key_w(EXPLORER_DIR_BG_SHELL_KEY, exe) != 0) return 1;
    return 0;
}

// =============================================================================
// Slot E: Non-blocking WinHTTP GitHub Release Update Check (winhttp)
// =============================================================================

static SRWLOCK g_upd_lock = SRWLOCK_INIT;
static int g_upd_running = 0;
static int g_upd_done = 0;
static uint8_t *g_upd_json = NULL;
static size_t g_upd_json_len = 0;

static DWORD WINAPI update_worker_proc(LPVOID param) {
    wchar_t *ua = (wchar_t *)param;
    HINTERNET hSession = NULL;
    HINTERNET hConnect = NULL;
    HINTERNET hRequest = NULL;
    uint8_t *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    const size_t max_bytes = 512u * 1024u;

    hSession = WinHttpOpen(
        ua ? ua : L"Blood-Explorer/0.9.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) goto done;
    WinHttpSetTimeouts(hSession, 4000, 4000, 4000, 4000);

    hConnect = WinHttpConnect(hSession, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) goto done;

    hRequest = WinHttpOpenRequest(
        hConnect,
        L"GET",
        L"/repos/Thomas-bent/Explorer/releases/latest",
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    if (!hRequest) goto done;

    if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) goto done;
    if (!WinHttpReceiveResponse(hRequest, NULL)) goto done;

    DWORD status = 0;
    DWORD status_sz = sizeof(status);
    if (!WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status,
            &status_sz,
            WINHTTP_NO_HEADER_INDEX) || status != 200u) {
        goto done;
    }

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
        if (len >= max_bytes) break;
        size_t want = (size_t)avail;
        if (want > max_bytes - len) want = max_bytes - len;
        if (len + want > cap) {
            size_t next_cap = (cap == 0) ? 16384u : cap * 2u;
            if (next_cap < len + want) next_cap = len + want;
            if (next_cap > max_bytes) next_cap = max_bytes;
            uint8_t *nb = (uint8_t *)realloc(buf, next_cap);
            if (!nb) break;
            buf = nb;
            cap = next_cap;
        }
        DWORD read_n = 0;
        if (!WinHttpReadData(hRequest, buf + len, (DWORD)want, &read_n) || read_n == 0) break;
        len += (size_t)read_n;
    }

done:
    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    free(ua);

    AcquireSRWLockExclusive(&g_upd_lock);
    free(g_upd_json);
    g_upd_json = buf;
    g_upd_json_len = len;
    g_upd_running = 0;
    g_upd_done = 1;
    ReleaseSRWLockExclusive(&g_upd_lock);
    return 0;
}

void explorer_win_start_update_check(const uint8_t *ver_utf8, size_t ver_len) {
    AcquireSRWLockExclusive(&g_upd_lock);
    if (g_upd_running) {
        ReleaseSRWLockExclusive(&g_upd_lock);
        return;
    }
    g_upd_running = 1;
    g_upd_done = 0;
    free(g_upd_json);
    g_upd_json = NULL;
    g_upd_json_len = 0;
    ReleaseSRWLockExclusive(&g_upd_lock);

    const wchar_t *prefix = L"Blood-Explorer/";
    size_t plen = wcslen(prefix);
    wchar_t *wver = (ver_utf8 && ver_len > 0) ? utf8_to_wide_alloc(ver_utf8, ver_len, 0) : NULL;
    size_t vlen = wver ? wcslen(wver) : 0u;
    wchar_t *ua = (wchar_t *)malloc((plen + vlen + 1u) * sizeof(wchar_t));
    if (ua) {
        memcpy(ua, prefix, plen * sizeof(wchar_t));
        if (wver && vlen > 0) memcpy(ua + plen, wver, vlen * sizeof(wchar_t));
        ua[plen + vlen] = L'\0';
    }
    free(wver);

    HANDLE ht = CreateThread(NULL, 0, update_worker_proc, ua, 0, NULL);
    if (!ht) {
        free(ua);
        AcquireSRWLockExclusive(&g_upd_lock);
        g_upd_running = 0;
        g_upd_done = 1;
        ReleaseSRWLockExclusive(&g_upd_lock);
        return;
    }
    CloseHandle(ht);
}

// Returns 0 if finished & JSON copied (empty *out_len means silent fail/offline),
// 1 if still pending or no check started, 2 if buffer too small (*out_len = required).
int32_t explorer_win_take_completed_update(uint8_t *out_buf, size_t out_cap, uint64_t *out_len) {
    if (out_len) *out_len = 0ULL;
    AcquireSRWLockExclusive(&g_upd_lock);
    if (!g_upd_done) {
        ReleaseSRWLockExclusive(&g_upd_lock);
        return 1;
    }
    if (out_len) *out_len = (uint64_t)g_upd_json_len;
    if (g_upd_json_len > 0 && (!out_buf || out_cap < g_upd_json_len)) {
        ReleaseSRWLockExclusive(&g_upd_lock);
        return 2;
    }
    if (g_upd_json_len > 0 && g_upd_json) {
        memcpy(out_buf, g_upd_json, g_upd_json_len);
    }
    free(g_upd_json);
    g_upd_json = NULL;
    g_upd_json_len = 0;
    g_upd_done = 0;
    ReleaseSRWLockExclusive(&g_upd_lock);
    return 0;
}
