class MlabMikrotik < Formula
  desc "CLI over the RouterOS REST API, for passive network security work"
  homepage "https://github.com/mlab-sh/mlab-mikrotik"
  version "1.0.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "60295fe8f5a91259defa9097c781fafc335db4d70e01da990d9a1f870e253cc9"
    else
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "f911e3231cdee378481b3e9c9ae661a22eaa73050cee53ef264e04963d561df8"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "bf287e95615ebfd236ba5f95d39d086f32a89081cc812b6bf2ba35c8dc3baf9d"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-mikrotik/releases/download/v#{version}/mlab-mikrotik-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "9ea55f2f50b9d277566d7b99ef096527539f885edd764c23970bd31772ce279c"
    end
  end

  def install
    bin.install "mlab-mikrotik"
  end

  test do
    assert_match "mlab-mikrotik", shell_output("#{bin}/mlab-mikrotik --version")
  end
end
