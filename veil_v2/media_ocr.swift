import CoreGraphics
import Foundation
import ImageIO
import PDFKit
import Vision

enum MediaError: Error {
    case usage
    case invalidInput
    case encryptedOrLocked
    case tooManyPages
    case renderFailed
    case ocrFailed
}

func recognizeText(in image: CGImage) throws -> String {
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.recognitionLanguages = ["zh-Hans", "en-US"]
    request.usesLanguageCorrection = true
    let handler = VNImageRequestHandler(cgImage: image, options: [:])
    try handler.perform([request])
    let lines = (request.results ?? []).compactMap { observation in
        observation.topCandidates(1).first?.string
    }
    return lines.joined(separator: "\n")
}

func renderPage(_ page: PDFPage, maxDimension: CGFloat = 4096.0) -> CGImage? {
    let rect = page.bounds(for: .mediaBox)
    guard rect.width > 0, rect.height > 0 else { return nil }
    var scale: CGFloat = 2.0
    let longest = max(rect.width, rect.height)
    if longest * scale > maxDimension {
        scale = maxDimension / longest
    }
    let width = max(1, Int((rect.width * scale).rounded()))
    let height = max(1, Int((rect.height * scale).rounded()))
    guard let colorSpace = CGColorSpace(name: CGColorSpace.sRGB),
          let context = CGContext(
              data: nil,
              width: width,
              height: height,
              bitsPerComponent: 8,
              bytesPerRow: 0,
              space: colorSpace,
              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
          ) else {
        return nil
    }
    context.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
    context.fill(CGRect(x: 0, y: 0, width: width, height: height))
    context.scaleBy(x: scale, y: scale)
    context.translateBy(x: -rect.origin.x, y: -rect.origin.y)
    page.draw(with: .mediaBox, to: context)
    return context.makeImage()
}

func flattenMetadata(_ dict: [AnyHashable: Any], prefix: String = "", out: inout [String: String]) {
    for (rawKey, value) in dict {
        guard let keyStr = rawKey as? String else { continue }
        let fullKey = prefix.isEmpty ? keyStr : "\(prefix).\(keyStr)"
        if out.count >= 64 { return }
        if let str = value as? String {
            let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                out[fullKey] = String(trimmed.prefix(1024))
            }
        } else if let num = value as? NSNumber {
            out[fullKey] = num.stringValue
        } else if let arr = value as? [Any] {
            let parts = arr.compactMap { item -> String? in
                if let s = item as? String { return s }
                if let n = item as? NSNumber { return n.stringValue }
                return nil
            }
            if !parts.isEmpty {
                out[fullKey] = String(parts.joined(separator: ", ").prefix(1024))
            }
        } else if let sub = value as? [AnyHashable: Any], prefix.isEmpty {
            flattenMetadata(sub, prefix: fullKey, out: &out)
        }
    }
}

func extractPDF(url: URL, maxPages: Int) throws -> [String: Any] {
    guard let doc = PDFDocument(url: url) else {
        throw MediaError.invalidInput
    }
    if doc.isLocked || doc.isEncrypted {
        throw MediaError.encryptedOrLocked
    }
    let count = doc.pageCount
    guard count > 0 else {
        throw MediaError.invalidInput
    }
    guard count <= maxPages else {
        throw MediaError.tooManyPages
    }
    var metadata: [String: String] = [:]
    if let attrs = doc.documentAttributes {
        flattenMetadata(attrs, out: &metadata)
    }
    var pages: [[String: Any]] = []
    for index in 0..<count {
        guard let page = doc.page(at: index) else {
            throw MediaError.invalidInput
        }
        let textLayer = (page.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        var annotationLines: [String] = []
        for ann in page.annotations {
            for field in [ann.userName, ann.contents, ann.widgetStringValue] {
                if let val = field?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty {
                    annotationLines.append(val)
                }
            }
        }
        guard let rendered = renderPage(page) else {
            throw MediaError.renderFailed
        }
        let ocrText = try recognizeText(in: rendered).trimmingCharacters(in: .whitespacesAndNewlines)
        pages.append([
            "page": index + 1,
            "text": textLayer,
            "annotations": annotationLines.joined(separator: "\n"),
            "ocr": ocrText,
        ])
    }
    return [
        "format": "pdf",
        "page_count": count,
        "metadata": metadata,
        "pages": pages,
    ]
}

func extractImage(url: URL, ext: String, maxPages: Int) throws -> [String: Any] {
    guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else {
        throw MediaError.invalidInput
    }
    let count = CGImageSourceGetCount(source)
    guard count > 0 else {
        throw MediaError.invalidInput
    }
    guard count <= maxPages else {
        throw MediaError.tooManyPages
    }
    var metadata: [String: String] = [:]
    if let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [AnyHashable: Any] {
        flattenMetadata(props, out: &metadata)
    }
    var pages: [[String: Any]] = []
    for index in 0..<count {
        guard let image = CGImageSourceCreateImageAtIndex(source, index, nil) else {
            throw MediaError.invalidInput
        }
        guard image.width > 0, image.height > 0, image.width <= 16384, image.height <= 16384 else {
            throw MediaError.invalidInput
        }
        let ocrText = try recognizeText(in: image).trimmingCharacters(in: .whitespacesAndNewlines)
        pages.append([
            "page": index + 1,
            "text": "",
            "annotations": "",
            "ocr": ocrText,
        ])
    }
    return [
        "format": ext,
        "page_count": count,
        "metadata": metadata,
        "pages": pages,
    ]
}

func run() -> Int32 {
    let args = CommandLine.arguments
    guard args.count >= 2 else {
        fputs("usage: veil-media-ocr <path> [--max-pages N]\n", stderr)
        return 2
    }
    var maxPages = 64
    var idx = 2
    while idx < args.count {
        if args[idx] == "--max-pages", idx + 1 < args.count, let parsed = Int(args[idx + 1]), parsed > 0, parsed <= 256 {
            maxPages = parsed
            idx += 2
        } else {
            fputs("invalid arguments\n", stderr)
            return 2
        }
    }
    let inputURL = URL(fileURLWithPath: args[1])
    let ext = inputURL.pathExtension.lowercased()
    do {
        let payload: [String: Any]
        if ext == "pdf" {
            payload = try extractPDF(url: inputURL, maxPages: maxPages)
        } else if ["png", "jpg", "jpeg", "webp", "tif", "tiff", "heic"].contains(ext) {
            payload = try extractImage(url: inputURL, ext: ext, maxPages: maxPages)
        } else {
            fputs("unsupported media format\n", stderr)
            return 3
        }
        let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        FileHandle.standardOutput.write(data)
        return 0
    } catch {
        fputs("media extraction failed\n", stderr)
        return 4
    }
}

exit(run())
