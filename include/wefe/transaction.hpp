#pragma once

#include <memory>

namespace wefe {

class PeImage;

// Rollback-safe editing of a PeImage. The transaction takes a deep snapshot when it begins; a
// failed or abandoned edit restores that snapshot, so a partially applied transformation never
// leaks into the caller's image. Commit keeps the edited image and releases the snapshot.
class ImageTransaction {
public:
    explicit ImageTransaction(PeImage& image);

    ~ImageTransaction();

    ImageTransaction(const ImageTransaction&) = delete;
    ImageTransaction& operator=(const ImageTransaction&) = delete;
    ImageTransaction(ImageTransaction&&) noexcept;
    ImageTransaction& operator=(ImageTransaction&&) = delete;

    void Commit() noexcept;

    void Rollback();

    [[nodiscard]] bool Active() const noexcept { return m_Snapshot != nullptr; }

private:
    PeImage* m_Image = nullptr;
    std::unique_ptr<PeImage> m_Snapshot;
};

} // namespace wefe
