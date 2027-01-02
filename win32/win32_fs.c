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
