import Foundation
import CryptoKit

func sha256OfFile(_ path: String) throws -> String {
    let fileURL = URL(filePath: path)
    let data = try Data(contentsOf: fileURL)
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}

func sha256OfData(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}