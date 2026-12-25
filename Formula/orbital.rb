class Orbital < Formula
  desc "Bare-metal Linux & Windows containers on Apple Silicon (Zero VM, Zero Rosetta)"
  homepage "https://github.com/h4xr/orbital"
  url "https://github.com/h4xr/orbital/releases/download/v0.1.0/orbital-0.1.0-darwin-arm64.tar.gz"
  version "0.1.0"
  sha256 "fe44728a8f5ed31daa75d4f85aa014e11ad01f678d694ae1b14de269841357ca"
  license "MIT"

  head "https://github.com/h4xr/orbital.git", branch: "main"

  depends_on arch: :arm64
  depends_on :macos

  def install
    if build.head?
      system "python3", "build.py"
      libexec.install "bin", "src", "build", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"
    else
      libexec.install Dir["*"]
    end

    bin.install_symlink libexec/"bin/orbital"
    bin.install_symlink libexec/"bin/orbi"
  end

  def post_install
    # Re-apply Apple Hypervisor.framework entitlement after Homebrew Mach-O relocation
    ent = libexec/"src/hvf.entitlements"
    return unless ent.exist?

    ["orbi-linux-arm64", "orbi-win-arm64"].each do |hvf_bin|
      target = libexec/"bin"/hvf_bin
      next unless target.exist?

      system "/usr/bin/codesign", "-s", "-", "--entitlements", ent, "--force", target
    end
  end

  def caveats
    <<~EOS
      Container images and state are stored in:
        ~/.orbital (override with ORBITAL_HOME)

      Quickstart:
        orbital pull --platform linux/arm64 alpine:latest --name alpine
        orbital run --rm alpine /bin/uname -a
    EOS
  end

  test do
    assert_match "orbital #{version}", shell_output("#{bin}/orbital --version")
    assert_match "orbital #{version}", shell_output("#{bin}/orbi --version")
  end
end
