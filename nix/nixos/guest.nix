# SPDX-License-Identifier: GPL-3.0-only
{ kernelModule, packages }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.hardware.voidport;
  kernel = config.boot.kernelPackages.kernel;
  modulePackage = config.boot.kernelPackages.callPackage kernelModule { };
in
{
  options.hardware.voidport = {
    enable = lib.mkEnableOption "voidport guest support (kernel module, udev binding rule for voidport-* virtio devices, and voidport/mount.voidport CLI)";

    package = lib.mkOption {
      type = lib.types.package;
      default = packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "voidport.packages.\${pkgs.stdenv.hostPlatform.system}.default";
      description = "Package providing voidport, mount.voidport, and voidport-mount-manager.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = kernel.config.isYes "RUST";
        message = "hardware.voidport requires a kernel built with CONFIG_RUST=y (boot.kernelPackages has kernel ${kernel.version}).";
      }
    ];

    boot.extraModulePackages = [ modulePackage ];
    # Loaded at boot for the mounts over TCP and unix sockets. The udev rule
    # loads it as well when a virtio device appears.
    boot.kernelModules = [ "voidport" ];
    services.udev.packages = [ modulePackage ];

    environment.systemPackages = [ cfg.package ];
    # mount(8) and the mount units of fileSystems find mount.voidport here.
    system.fsPackages = [ cfg.package ];
  };
}
