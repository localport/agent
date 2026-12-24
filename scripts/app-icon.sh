#!/usr/bin/env bash
# Renders packaging/macos/AppIcon.icns from AppIcon.svg. Needs macOS with the
# Command Line Tools. Run it after a change to the SVG and commit both files.
#
# With dark icons on, macOS 27 repaints an icon whose background looks plain
# black. Frost of 3 px cells at every size, and no size under 256 px, keep the
# brand green; macOS scales the rest.
set -euo pipefail

dir="$(cd "$(dirname "$0")/../packaging/macos" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/AppIcon.iconset"

cat >"$work/render.swift" <<'SWIFT'
import AppKit
let a = CommandLine.arguments
// The website logo's frost: white value noise in two octaves, up to 22% over the green.
let amp = 0.22, cell = 3.0
let svg = NSImage(contentsOfFile: a[1])!
func rep(_ px: Int) -> NSBitmapImageRep {
  NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                   hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
}
var seed: UInt64 = 11
func rnd() -> Double {
  seed = seed &* 6364136223846793005 &+ 1442695040888963407
  return Double(seed >> 33) / Double(1 << 31)
}
func layer(_ n: Int, _ cell: Double) -> (Int, Int) -> Double {
  let w = Int(Double(n) / cell) + 3
  let grid = (0..<(w * w)).map { _ in rnd() }
  func s(_ t: Double) -> Double { t * t * (3 - 2 * t) }
  return { x, y in
    let fx = Double(x) / cell, fy = Double(y) / cell
    let ix = Int(fx), iy = Int(fy)
    let u = s(fx - Double(ix)), v = s(fy - Double(iy))
    let top = grid[iy * w + ix] * (1 - u) + grid[iy * w + ix + 1] * u
    let bottom = grid[(iy + 1) * w + ix] * (1 - u) + grid[(iy + 1) * w + ix + 1] * u
    return top * (1 - v) + bottom * v
  }
}
for (name, px) in [("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512), ("512x512@2x", 1024)] {
  let r = rep(px)
  NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: r)
  NSGraphicsContext.current!.imageInterpolation = .high
  svg.draw(in: NSRect(x: 0, y: 0, width: px, height: px))
  NSGraphicsContext.current!.flushGraphics()
  seed = 11
  let l1 = layer(px, cell), l2 = layer(px, cell / 2), p = r.bitmapData!, bpr = r.bytesPerRow
  for y in 0..<px {
    for x in 0..<px {
      let q = p + y * bpr + x * 4
      guard q[1] > 60 else { continue }
      let k = amp * (l1(x, y) * 0.67 + l2(x, y) * 0.33), al = Double(q[3])
      for c in 0..<3 { q[c] = UInt8(min(al, Double(q[c]) + (al - Double(q[c])) * k)) }
    }
  }
  try! r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(a[2])/icon_\(name).png"))
}
SWIFT
swift "$work/render.swift" "$dir/AppIcon.svg" "$work/AppIcon.iconset"
iconutil --convert icns --output "$dir/AppIcon.icns" "$work/AppIcon.iconset"
