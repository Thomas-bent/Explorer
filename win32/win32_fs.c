#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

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
