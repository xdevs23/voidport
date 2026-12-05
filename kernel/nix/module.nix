{
  lib,
  stdenv,
  rustPlatform,
  rustc,
  cargo,
  clippy,
  writeText,
  kernel,
  kbuildStdenv ? stdenv,
}:
let
  legacyKernel = lib.versionOlder kernel.version "7.0";
  exclusiveCreate = lib.versionAtLeast kernel.version "7.3";
  typedBarriers = lib.versionAtLeast kernel.version "7.3";
  userspaceInitFs = lib.versionAtLeast kernel.version "7.3";
  clockId = lib.versionAtLeast kernel.version "7.4";
  constIdmap = lib.versionAtLeast kernel.version "7.4";
  lockFile = ../../Cargo.lock;
  protoSrc = ../../crates/voidport-proto;
  sessionSrc = ../../crates/voidport-session;
  mountAbiSrc = ../../crates/voidport-mount-abi;

  vendor = rustPlatform.importCargoLock { inherit lockFile; };

  lock = builtins.fromTOML (builtins.readFile lockFile);
  versionOf =
    name:
    (lib.findFirst (
      package: package.name == name
    ) (throw "${name} is not in the workspace lockfile") lock.package).version;

  zerocopySrc = "${vendor}/zerocopy-${versionOf "zerocopy"}";
  zerocopyDeriveSrc = "${vendor}/zerocopy-derive-${versionOf "zerocopy-derive"}";

  # `zerocopy-derive` is a proc macro for the build machine, compiled with the
  # ordinary sysroot like `rust/libmacros.so` of the kernel. cargo builds it as a
  # dependency of a holder package, never as the root package, because cargo
  # resolves the development dependencies of a root package, and those are
  # outside the vendored directory.
  procMacro = stdenv.mkDerivation {
    name = "voidport-zerocopy-derive";
    nativeBuildInputs = [
      rustc
      cargo
    ];
    dontUnpack = true;
    buildPhase = ''
      mkdir -p holder/src .cargo
      : > holder/src/lib.rs
      cat > holder/Cargo.toml <<EOF
      [package]
      name = "voidport-kernel-procmacro-holder"
      version = "0.0.0"
      edition = "2021"

      [dependencies]
      zerocopy-derive = "=${versionOf "zerocopy-derive"}"
      EOF
      cat > .cargo/config.toml <<EOF
      [source.crates-io]
      replace-with = "vendored"
      [source.vendored]
      directory = "${vendor}"
      EOF
      CARGO_HOME=$PWD/.cargo-home CARGO_TARGET_DIR=$PWD/target \
        cargo build --release --offline --manifest-path holder/Cargo.toml \
          --package zerocopy-derive
    '';
    installPhase = ''
      mkdir -p "$out/deps"
      cp target/release/libzerocopy_derive.so "$out/"
      cp target/release/deps/*.so "$out/deps/"
    '';
  };
  # Files whose logic reads no kernel object, each under the name of the test
  # that includes it by path. The tests are compiled and run on the host, with
  # the session core built for the host as cargo builds it: the registry crate
  # with its lints capped, the workspace crates with warnings denied.
  hostTested = {
    device_number = "voidport/device_number";
    parts = "voidport/parts";
    readahead = "voidport/readahead";
    compound_head = "transport/compound_head";
    dial_failure = "transport/dial_failure";
    trace_record = "tests/vfs_trace_record";
  };
  hostCrateSearch = "-L host/crates -L ${procMacro}/deps";
  hostTests = stdenv.mkDerivation {
    name = "voidport-kernel-host-tests";
    nativeBuildInputs = [ rustc ];
    dontUnpack = true;
    buildPhase = ''
      mkdir -p host/tests host/voidport host/transport host/crates
      rustc --edition=2021 --crate-type rlib --crate-name zerocopy --cap-lints allow \
        --cfg 'feature="derive"' \
        --extern zerocopy_derive=${procMacro}/libzerocopy_derive.so \
        --out-dir host/crates ${zerocopySrc}/src/lib.rs
      rustc --edition=2024 --crate-type rlib --crate-name voidport_proto -Dwarnings \
        ${hostCrateSearch} --extern zerocopy=host/crates/libzerocopy.rlib \
        --out-dir host/crates ${protoSrc}/src/lib.rs
      rustc --edition=2024 --crate-type rlib --crate-name voidport_session -Dwarnings \
        ${hostCrateSearch} --extern voidport_proto=host/crates/libvoidport_proto.rlib \
        --out-dir host/crates ${sessionSrc}/src/lib.rs
      ${lib.concatStrings (lib.mapAttrsToList (name: path: ''
        cp ${../tests + "/${name}.rs"} host/tests/${name}.rs
        cp ${../. + "/${path}.rs"} host/${path}.rs
        rustc --edition=2021 --test -Dwarnings ${hostCrateSearch} \
          --extern voidport_session=host/crates/libvoidport_session.rlib \
          host/tests/${name}.rs -o ${name}-tests
        ./${name}-tests
      '') hostTested)}
    '';
    installPhase = ''mkdir -p "$out"; touch "$out/passed"'';
  };

  # The module is linked by the linker of the kernel it targets. The compiler
  # cache replaces only the compilers, and make takes the last of two
  # assignments.
  cachedCompiler = kbuildStdenv.cc.cc.isCcache or false;
  compilerFlags = lib.escapeShellArgs (kernel.commonMakeFlags
    ++ lib.optionals cachedCompiler [
      (if stdenv.cc.isClang then "CC=${kbuildStdenv.cc.cc}/bin/clang" else "CC=${kbuildStdenv.cc}/bin/gcc")
      "HOSTCC=${kbuildStdenv.cc}/bin/cc"
      "HOSTCXX=${kbuildStdenv.cc}/bin/c++"
    ]) + " ";

  kbuild =
    {
      goal,
      products,
      suffix,
      lint ? false,
    }:
    kbuildStdenv.mkDerivation ({
      name = "voidport-kernel-${suffix}-${kernel.modDirVersion}";
      src = ../.;

      nativeBuildInputs = [ rustc ] ++ lib.optional lint clippy
        ++ kernel.moduleBuildDependencies;

      KDIR = "${kernel.dev}/lib/modules/${kernel.modDirVersion}/build";
      KRUSTFLAGS = "-Dwarnings"
        + lib.optionalString legacyKernel " --cfg voidport_legacy_kernel"
        + lib.optionalString exclusiveCreate " --cfg voidport_exclusive_create"
        + lib.optionalString typedBarriers " --cfg voidport_typed_barriers"
        + lib.optionalString userspaceInitFs " --cfg voidport_userspace_init_fs"
        + lib.optionalString clockId " --cfg voidport_clock_id"
        + lib.optionalString constIdmap " --cfg voidport_const_idmap";
      VOIDPORT_PROTO_SRC = protoSrc;
      VOIDPORT_SESSION_SRC = sessionSrc;
      VOIDPORT_MOUNT_ABI_SRC = mountAbiSrc;
      VOIDPORT_ZEROCOPY_SRC = zerocopySrc;
      VOIDPORT_PROCMACRO_DIR = procMacro;

      dontFixup = true;

      # kbuild reads `CLIPPY` only from a command line.
      buildPhase = ''
        runHook preBuild
        make ${compilerFlags}${lib.optionalString lint "CLIPPY=1 "}${goal}
        runHook postBuild
      '';

      installPhase = ''
        runHook preInstall
        ${lib.concatMapStringsSep "\n" (p: ''install -Dm444 ${p} "$out/${p}"'') products}
        runHook postInstall
      '';
    } // lib.optionalAttrs cachedCompiler {
      # The wrapper seed flag must not depend on the output store path.
      NIX_OUTPATH_USED_AS_RANDOM_SEED = "vp-kbuild";
    });

  wireCrate = kbuild {
    goal = "wire-crate";
    products = [ "voidport/voidport_proto.o" ];
    suffix = "wire-crate";
  };

  sessionCrate = kbuild {
    goal = "session-crate";
    products = [ "voidport/voidport_session.o" ];
    suffix = "session-crate";
  };

  mountAbiCrate = kbuild {
    goal = "mount-abi-crate";
    products = [ "voidport/voidport_mount_abi.o" ];
    suffix = "mount-abi-crate";
  };

  # clippy-driver replaces the compiler, so this is a build of its own.
  linted = kbuild {
    goal = "all";
    products = [ "voidport/voidport.ko" ];
    suffix = "clippy";
    lint = true;
  };

  crateInputs = writeText "voidport-kernel-crate-inputs.json" (
    builtins.toJSON {
      voidport-proto = "${protoSrc}";
      voidport-session = "${sessionSrc}";
      voidport-mount-abi = "${mountAbiSrc}";
      lockfile = "${lockFile}";
      zerocopy = versionOf "zerocopy";
      zerocopy-derive = versionOf "zerocopy-derive";
    }
  );
in
(kbuild {
  goal = "all";
  products = [ "voidport/voidport.ko" ];
  suffix = "module";
}).overrideAttrs
  (previous: {
    # Install through kbuild's modules_install so the module is signed,
    # compressed to match the target kernel, and paired with the .ko.cer file
    # NixOS aggregateModules expects, while keeping uncompressed
    # voidport/voidport.ko at the build-tree path for test harnesses.
    postInstall = ''
      make ${compilerFlags}-C "$KDIR" M="$PWD" INSTALL_MOD_PATH="$out" INSTALL_MOD_DIR=extra DEPMOD=true modules_install
      install -Dm444 udev/60-voidport.rules "$out/lib/udev/rules.d/60-voidport.rules"
    '';
    passthru = (previous.passthru or { }) // {
      inherit wireCrate sessionCrate mountAbiCrate linted crateInputs hostTests;
    };
  })
