class MlabMikrotik < Formula
  desc "CLI over the RouterOS REST API, for passive network security work"
  homepage "https://github.com/mlab-sh/mlab-mikrotik"
  version "1.0.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "f87070b195553ac5d7f95573f20c0fb3e08a6ca50090b23c02593d6bdfe524a0"
    else
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "b5ef533717eeab267f8f8da4a0dcfd14230d0314595fe2d3db7d13eb9098957d"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "986a7e57f37b53cccfe63f2ab41044e62ab4ea6f74220954a6f5eb3fa9eead87"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d5fcccfe7b1f198616b118e84badfc1e2e25e995ea59f6314e2a7b04bde7035e"
    end
  end

  def install
    bin.install "mlab-mikrotik"
  end

  test do
    assert_match "mlab-mikrotik", shell_output("#{bin}/mlab-mikrotik --version")
  end
end
