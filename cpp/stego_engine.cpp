#include <pybind11/pybind11.h>
#include <pybind11/numpy.h>
#include <pybind11/stl.h>
#include <cstdint>
#include <vector>
#include <numeric>
#include <random>
#include <stdexcept>
#include <algorithm>

namespace py = pybind11;

// Generate deterministic random pixel channel indices using Partial Fisher-Yates
// If skip_bits > 0, it first consumes those indices with header_seed so payload never collides with header
std::vector<size_t> get_scattered_indices(
    size_t total_channels,
    size_t target_bits,
    uint64_t seed,
    size_t skip_bits = 0,
    uint64_t skip_seed = 0
) {
    if (skip_bits + target_bits > total_channels) {
        throw std::runtime_error("CapacityError: Image buffer too small for required bits.");
    }

    std::vector<size_t> pool(total_channels);
    std::iota(pool.begin(), pool.end(), 0); // [0, 1, 2, ..., total_channels - 1]

    // Stage 1: Reserve/consume header indices if we are scattering the payload
    if (skip_bits > 0) {
        std::mt19937_64 header_rng(skip_seed);
        for (size_t i = 0; i < skip_bits; ++i) {
            std::uniform_int_distribution<size_t> dist(i, total_channels - 1);
            std::swap(pool[i], pool[dist(header_rng)]);
        }
    }

    // Stage 2: Select target_bits indices from remaining pool [skip_bits ... total_channels - 1]
    std::mt19937_64 rng(seed);
    std::vector<size_t> selected;
    selected.reserve(target_bits);

    for (size_t i = skip_bits; i < skip_bits + target_bits; ++i) {
        std::uniform_int_distribution<size_t> dist(i, total_channels - 1);
        std::swap(pool[i], pool[dist(rng)]);
        selected.push_back(pool[i]);
    }

    return selected;
}

// Inject bytes into LSBs of image_buffer in-place
void embed_bytes_cpp(
    py::array_t<uint8_t, py::array::c_style | py::array::forcecast> image_buffer,
    py::bytes payload,
    uint64_t seed,
    size_t skip_bits = 0,
    uint64_t skip_seed = 0
) {
    py::buffer_info info = image_buffer.request();
    auto* img_ptr = static_cast<uint8_t*>(info.ptr);
    size_t total_channels = static_cast<size_t>(info.size);

    std::string data = payload;
    size_t num_bits = data.size() * 8;

    std::vector<size_t> indices = get_scattered_indices(
        total_channels, num_bits, seed, skip_bits, skip_seed
    );

    size_t bit_idx = 0;
    for (unsigned char byte : data) {
        for (int shift = 7; shift >= 0; --shift) {
            uint8_t bit = (byte >> shift) & 1U;
            size_t pixel_pos = indices[bit_idx++];
            // Clear LSB (& 0xFE) and inject secret bit (| bit)
            img_ptr[pixel_pos] = (img_ptr[pixel_pos] & 0xFEU) | bit;
        }
    }
}

// Extract exact num_bytes from LSBs of image_buffer
py::bytes extract_bytes_cpp(
    py::array_t<uint8_t, py::array::c_style | py::array::forcecast> image_buffer,
    size_t num_bytes,
    uint64_t seed,
    size_t skip_bits = 0,
    uint64_t skip_seed = 0
) {
    py::buffer_info info = image_buffer.request();
    const auto* img_ptr = static_cast<const uint8_t*>(info.ptr);
    size_t total_channels = static_cast<size_t>(info.size);

    size_t num_bits = num_bytes * 8;
    std::vector<size_t> indices = get_scattered_indices(
        total_channels, num_bits, seed, skip_bits, skip_seed
    );

    std::string out(num_bytes, '\0');
    size_t bit_idx = 0;

    for (size_t b = 0; b < num_bytes; ++b) {
        uint8_t current_byte = 0;
        for (int shift = 7; shift >= 0; --shift) {
            size_t pixel_pos = indices[bit_idx++];
            uint8_t bit = img_ptr[pixel_pos] & 1U;
            current_byte = (current_byte << 1) | bit;
        }
        out[b] = static_cast<char>(current_byte);
    }

    return py::bytes(out);
}

PYBIND11_MODULE(stego_cpp, m) {
    m.doc() = "High-Speed C++17 Bitwise LSB & PRNG Steganography Engine";
    m.def("embed_bytes", &embed_bytes_cpp,
          py::arg("image_buffer"), py::arg("payload"), py::arg("seed"),
          py::arg("skip_bits") = 0, py::arg("skip_seed") = 0,
          "Embed raw bytes into scattered pixel LSBs in-place");
    m.def("extract_bytes", &extract_bytes_cpp,
          py::arg("image_buffer"), py::arg("num_bytes"), py::arg("seed"),
          py::arg("skip_bits") = 0, py::arg("skip_seed") = 0,
          "Extract raw bytes from scattered pixel LSBs");
}