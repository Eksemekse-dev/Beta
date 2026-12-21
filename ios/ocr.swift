// Wypisuje tekst rozpoznany na zrzucie ekranu (kontrola interfejsu w CI).
import AppKit
import Vision

let url = URL(fileURLWithPath: CommandLine.arguments[1])
let request = VNRecognizeTextRequest()
try VNImageRequestHandler(url: url).perform([request])
for result in request.results ?? [] {
    if let text = result.topCandidates(1).first { print(text.string) }
}
