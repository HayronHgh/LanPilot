#include "render.hpp"

#include <wincodec.h>

#include <algorithm>
#include <cstring>

namespace rwn::ui {

MemoryCanvas::MemoryCanvas(const int width, const int height) : width_(width), height_(height) {
    dc_ = CreateCompatibleDC(nullptr);
    if (!dc_ || width <= 0 || height <= 0) return;
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
    void* bits{};
    bitmap_ = CreateDIBSection(dc_, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bitmap_) return;
    bits_ = static_cast<const std::uint32_t*>(bits);
    old_ = SelectObject(dc_, bitmap_);
}

MemoryCanvas::~MemoryCanvas() {
    if (bitmap_) {
        SelectObject(dc_, old_);
        DeleteObject(bitmap_);
    }
    if (dc_) DeleteDC(dc_);
}

Bitmap MemoryCanvas::bitmap() const {
    Bitmap out{.width = width_, .height = height_, .pixels = {}};
    if (!bits_) return out;
    GdiFlush();
    out.pixels.assign(bits_, bits_ + static_cast<std::size_t>(width_) * static_cast<std::size_t>(height_));
    return out;
}

namespace {

[[nodiscard]] bool shown_style(const HWND window) {
    return (GetWindowLongPtrW(window, GWL_STYLE) & WS_VISIBLE) != 0;
}

// `window` and its shown children, inside `clip` (device pixels of the root).
void print_tree(const HWND root, const HWND window, const HDC dc, const RECT clip) {
    // The window's frame and scroll bars at its window origin...
    RECT bounds{};
    GetWindowRect(window, &bounds);
    MapWindowPoints(nullptr, root, reinterpret_cast<POINT*>(&bounds), 2);
    RECT client{};
    GetClientRect(window, &client);
    POINT origin{0, 0};
    MapWindowPoints(window, root, &origin, 1);
    RECT client_box{origin.x, origin.y, origin.x + client.right, origin.y + client.bottom};
    RECT frame_clip{};
    if (!IntersectRect(&frame_clip, &clip, &bounds)) return;
    if (window != root && !EqualRect(&bounds, &client_box)) {
        const int saved = SaveDC(dc);
        const auto region = CreateRectRgnIndirect(&frame_clip);
        SelectClipRgn(dc, region);
        DeleteObject(region);
        SetViewportOrgEx(dc, bounds.left, bounds.top, nullptr);
        SendMessageW(window, WM_PRINT, reinterpret_cast<WPARAM>(dc), PRF_NONCLIENT);
        RestoreDC(dc, saved);
    }
    // ...then its client area at the client origin...
    RECT inner{};
    if (!IntersectRect(&inner, &frame_clip, &client_box)) return;
    {
        const int saved = SaveDC(dc);
        const auto region = CreateRectRgnIndirect(&inner);
        SelectClipRgn(dc, region);
        DeleteObject(region);
        SetViewportOrgEx(dc, origin.x, origin.y, nullptr);
        SendMessageW(window, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(dc), PRF_CLIENT | PRF_ERASEBKGND);
        RestoreDC(dc, saved);
    }
    // ...then its children, bottom of the z-order first.
    for (HWND child = GetWindow(GetWindow(window, GW_CHILD), GW_HWNDLAST); child; child = GetWindow(child, GW_HWNDPREV))
        if (shown_style(child)) print_tree(root, child, dc, inner);
}

}  // namespace

Bitmap render_client(const HWND window) {
    RECT client{};
    if (!window || !GetClientRect(window, &client) || client.right <= 0 || client.bottom <= 0) return {};
    MemoryCanvas canvas(client.right, client.bottom);
    if (!canvas.ready()) return {};
    print_tree(window, window, canvas.dc(), client);
    return canvas.bitmap();
}

bool write_png(const std::filesystem::path& file, const Bitmap& image) {
    if (image.width <= 0 || image.height <= 0 ||
        image.pixels.size() != static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height))
        return false;
    // 24-bit BGR rows, 4-byte aligned (GDI leaves the alpha byte 0, which
    // would read as transparent).
    const UINT stride = (static_cast<UINT>(image.width) * 3U + 3U) & ~3U;
    std::vector<BYTE> rows(static_cast<std::size_t>(stride) * static_cast<std::size_t>(image.height));
    for (int y = 0; y < image.height; ++y)
        for (int x = 0; x < image.width; ++x) {
            const auto pixel = image.pixels[static_cast<std::size_t>(y) * static_cast<std::size_t>(image.width) +
                                            static_cast<std::size_t>(x)];
            auto* out = rows.data() + static_cast<std::size_t>(y) * stride + static_cast<std::size_t>(x) * 3U;
            out[0] = static_cast<BYTE>(pixel & 0xFFU);
            out[1] = static_cast<BYTE>((pixel >> 8) & 0xFFU);
            out[2] = static_cast<BYTE>((pixel >> 16) & 0xFFU);
        }
    IWICImagingFactory* factory{};
    IWICStream* stream{};
    IWICBitmapEncoder* encoder{};
    IWICBitmapFrameEncode* frame{};
    bool ok = false;
    do {
        if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))))
            break;
        if (FAILED(factory->CreateStream(&stream)) ||
            FAILED(stream->InitializeFromFilename(file.c_str(), GENERIC_WRITE)))
            break;
        if (FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
            FAILED(encoder->Initialize(stream, WICBitmapEncoderNoCache)) ||
            FAILED(encoder->CreateNewFrame(&frame, nullptr)) || FAILED(frame->Initialize(nullptr)) ||
            FAILED(frame->SetSize(static_cast<UINT>(image.width), static_cast<UINT>(image.height))))
            break;
        WICPixelFormatGUID format = GUID_WICPixelFormat24bppBGR;
        if (FAILED(frame->SetPixelFormat(&format)) || !IsEqualGUID(format, GUID_WICPixelFormat24bppBGR)) break;
        if (FAILED(frame->WritePixels(static_cast<UINT>(image.height), stride, static_cast<UINT>(rows.size()),
                                      rows.data())) ||
            FAILED(frame->Commit()) || FAILED(encoder->Commit()))
            break;
        ok = true;
    } while (false);
    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    if (factory) factory->Release();
    return ok;
}

}  // namespace rwn::ui
