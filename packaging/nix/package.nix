# Nex as a Nix package, built from this checkout. default.nix at the root calls it with
# nixpkgs; a nixpkgs-style caller can take it with callPackage. Wye's, adapted.
{
  cmake,
  copyDesktopItems,
  dejavu_fonts,
  freetype,
  harfbuzz,
  lib,
  libGL,
  libicns,
  makeDesktopItem,
  ninja,
  pkg-config,
  rcodesign,
  sdl3,
  stdenv,
}:
let
  root = ../..;
  # The version CMakeLists.txt states, so the two cannot disagree.
  version = lib.pipe (root + "/CMakeLists.txt") [
    builtins.readFile
    (lib.splitString "\n")
    (map (builtins.match "project\\(nex VERSION ([0-9.]+) .*"))
    (lib.findFirst (m: m != null) (throw "no project(nex VERSION ...) in CMakeLists.txt"))
    builtins.head
  ];
in
stdenv.mkDerivation (finalAttrs: {
  pname = "nex";
  inherit version;

  # The checkout without what earlier builds left in it.
  src = lib.cleanSourceWith {
    src = lib.cleanSource root;
    filter =
      path: type:
      let
        rel = lib.removePrefix (toString root + "/") (toString path);
      in
      !(lib.elem rel [
        "build"
        "compile_commands.json"
        ".cache"
        "fuzz/corpus"
      ])
      && !(lib.hasPrefix "result" rel);
  };

  nativeBuildInputs = [
    cmake
    ninja
    pkg-config
  ]
  ++ lib.optionals stdenv.hostPlatform.isDarwin [
    libicns
    rcodesign
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    copyDesktopItems
  ];

  buildInputs = [
    freetype
    harfbuzz
    sdl3
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    libGL
  ];

  # Nex looks for its fonts at fixed paths under /usr/share/fonts, which NixOS does not
  # have: point the DejaVu ones at the package.
  postPatch = lib.optionalString stdenv.hostPlatform.isLinux ''
    substituteInPlace src/app/main.c src/app/about.c \
      --replace-fail /usr/share/fonts/truetype/dejavu/ ${dejavu_fonts}/share/fonts/truetype/
  '';

  cmakeFlags = [
    (lib.cmakeFeature "NEX_APP" "ON")
  ];

  # Only the application: the tests and fuzz targets are not installed.
  ninjaFlags = [ "nex" ];

  desktopItems = lib.optionals stdenv.hostPlatform.isLinux [
    (makeDesktopItem {
      name = "nex";
      desktopName = "Nex";
      comment = finalAttrs.meta.description;
      exec = "nex %f";
      icon = "nex";
      categories = [
        "Network"
        "Monitor"
      ];
      mimeTypes = [ "application/vnd.tcpdump.pcap" "application/x-pcapng" ];
    })
  ];

  installPhase = ''
    runHook preInstall
  ''
  # The same bundle as `make app`, with png2icns in place of iconutil, which is not in nixpkgs.
  + lib.optionalString stdenv.hostPlatform.isDarwin ''
    app=$out/Applications/Nex.app
    mkdir -p $app/Contents/MacOS $app/Contents/Resources nex.iconset

    for s in 16 32 48 128 256 512 1024; do
      ./nex --write-icon nex.iconset/icon_''${s}.png $s
    done
    png2icns $app/Contents/Resources/nex.icns nex.iconset/*.png

    install -m755 nex $app/Contents/MacOS/nex

    install -m644 ../packaging/macos/Info.plist $app/Contents/Info.plist
    substituteInPlace $app/Contents/Info.plist \
      --replace-fail '<string>0.1</string>' '<string>${finalAttrs.version}</string>' \
      --replace-fail '<string>1</string>' '<string>${finalAttrs.version}</string>'

    mkdir -p $out/bin
    ln -s $app/Contents/MacOS/nex $out/bin/nex
  ''
  + lib.optionalString (!stdenv.hostPlatform.isDarwin) ''
    install -Dm755 nex $out/bin/nex

    for s in 16 32 48 64 128 256 512; do
      dir=$out/share/icons/hicolor/''${s}x''${s}/apps
      mkdir -p $dir
      ./nex --write-icon $dir/nex.png $s
    done
  ''
  + ''
    runHook postInstall
  '';

  # An ad-hoc signature of the whole bundle, as `make app` makes: one of the program alone
  # does not bind the Info.plist, and macOS then refuses the bundle's notifications.
  postFixup = lib.optionalString stdenv.hostPlatform.isDarwin ''
    rcodesign sign $out/Applications/Nex.app
  '';

  meta = {
    description = "Network traffic monitor written from scratch in C, drawn like Wye";
    homepage = "https://github.com/lucazulian/nex";
    license = lib.licenses.gpl3Plus;
    maintainers = [ ];
    mainProgram = "nex";
    platforms = lib.platforms.darwin ++ lib.platforms.linux;
  };
})
