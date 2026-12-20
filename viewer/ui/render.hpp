// Off-screen pictures of LanPilot's own windows, for the documentation
// screenshots (`rwn-viewer.exe --render-screens <dir>`, Task 7). Nothing is
// shown, captured from the screen or read back from the desktop: each window
// draws itself into a memory bitmap, as its own painting would.
#pragma once
#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <vector>

namespace rwn::ui {

// 32-bit top-down pixels (0x00RRGGBB, GDI's BI_RGB layout).
struct Bitmap {
    int width{}, height{};
    std::vector<std::uint32_t> pixels;
};

// A memory DC with a fresh 32-bit top-down DIB `width` x `height` selected.
class MemoryCanvas {
public:
    MemoryCanvas(int width, int height);
    ~MemoryCanvas();
    MemoryCanvas(const MemoryCanvas&) = delete;
    MemoryCanvas& operator=(const MemoryCanvas&) = delete;
    [[nodiscard]] HDC dc() const { return dc_; }
    [[nodiscard]] bool ready() const { return bitmap_ != nullptr; }
    [[nodiscard]] Bitmap bitmap() const;  // a copy of the pixels drawn so far

private:
    int width_{}, height_{};
    HDC dc_{};
    HBITMAP bitmap_{};
    HGDIOBJ old_{};
    const std::uint32_t* bits_{};
};

// `window`'s client area with every child whose WS_VISIBLE style is set (the
// window itself may be hidden), each drawn through WM_PRINT (its frame and
// scroll bars) and WM_PRINTCLIENT, bottom of the z-order first, clipped to
// its parents. Windows that paint only in WM_PAINT must answer
// WM_PRINTCLIENT too.
Bitmap render_client(HWND window);

// A PNG (24-bit, no alpha) through WIC. The caller's thread has COM.
bool write_png(const std::filesystem::path& file, const Bitmap& image);

}  // namespace rwn::ui
