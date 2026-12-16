{
  inputs = {
    # nixpkgs-unstable (not nixos-unstable) so darwin builds are cached too
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }:
    let
      lib = nixpkgs.lib;

      perSystem = system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          craneLib = crane.mkLib pkgs;

          commonArgs = {
            inherit (craneLib.crateNameFromCargoToml { cargoToml = ./Cargo.toml; }) pname version;
            src = craneLib.cleanCargoSource ./.;
            strictDeps = true;
            cargoExtraArgs = "--locked";
          };

          # Dependencies alone, so they stay cached until Cargo.lock changes
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;

          sock-it-forward = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
            meta = {
              description = "Public to private TCP and UDP socket forwarding over iroh";
              homepage = "https://github.com/tsar-boomba/sock-it-forward";
              mainProgram = "sock-it-forward";
            };
          });
        in {
          packages = {
            inherit sock-it-forward;
            default = sock-it-forward;
          };

          # `nix develop`: the same rust toolchain the package builds with
          devShells.default = craneLib.devShell {
            inputsFrom = [ sock-it-forward ];
            packages = [ pkgs.rust-analyzer ];
          };
        };

      outputsBySystem = lib.genAttrs
        [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ]
        perSystem;
    in {
      packages = lib.mapAttrs (_: o: o.packages) outputsBySystem;
      devShells = lib.mapAttrs (_: o: o.devShells) outputsBySystem;

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.sock-it-forward;
          bin = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/sock-it-forward";
          stateDir = "/var/lib/sock-it-forward";

          # The binary wants the key as 32 raw bytes in the state dir (it writes
          # secret.key.pub beside it), so decode the hex credential into place
          installSecretKey = pkgs.writeShellScript "sock-it-forward-install-key" ''
            set -eu
            export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.xxd ]}
            umask 077
            key=$(tr -d '[:space:]' < "$CREDENTIALS_DIRECTORY/secret-key")
            case "$key" in
              *[!0-9a-fA-F]*) echo "secretKeyFile must contain only hex characters" >&2; exit 1 ;;
            esac
            if [ "''${#key}" -ne 64 ]; then
              echo "secretKeyFile must be 64 hex characters (32 bytes), got ''${#key}" >&2
              exit 1
            fi
            printf '%s' "$key" | xxd -r -p > ${stateDir}/secret.key.tmp
            mv -f ${stateDir}/secret.key.tmp ${stateDir}/secret.key
          '';

          args =
            if cfg.mode == "public" then
              [ "public" "--secret-key" "${stateDir}/secret.key" ]
              ++ lib.concatMap (a: [ "--addrs" a ]) cfg.public.addrs
              ++ lib.concatMap (a: [ "--udp-addrs" a ]) cfg.public.udpAddrs
              ++ [ "--private-side-key" cfg.public.privateSideKey ]
            else
              [ "private" "--secret-key" "${stateDir}/secret.key"
                "--public-side-key" cfg.private.publicSideKey ]
              ++ lib.concatMap (m: [ "--map" m ]) cfg.private.mappings;
        in {
          options.services.sock-it-forward = {
            enable = lib.mkEnableOption "sock-it-forward tunnel";

            mode = lib.mkOption {
              type = lib.types.enum [ "public" "private" ];
              description = "Which side of the tunnel this machine runs.";
            };

            secretKeyFile = lib.mkOption {
              type = lib.types.nullOr (lib.types.pathWith { inStore = false; absolute = true; });
              default = null;
              example = "/run/secrets/sock-it-forward-secret-key";
              description = ''
                File with this side's secret key as 64 hex characters, e.g. a
                sops-nix secret. Its public key is what the other side pins, so
                setting this keeps the tunnel identity across reinstalls. When
                null, a key is generated on first start and kept in
                ${stateDir}/secret.key.
              '';
            };

            public = {
              addrs = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "0.0.0.0:4433" ];
                description = "Socket addresses to listen on for TCP (public mode).";
              };
              udpAddrs = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "0.0.0.0:53" ];
                description = "Socket addresses to listen on for UDP (public mode).";
              };
              privateSideKey = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "Only allowed private-side public key (Base64 or hex). Required in public mode.";
              };
            };

            private = {
              publicSideKey = lib.mkOption {
                type = lib.types.str;
                description = "Public key of the public side (Base64 or hex).";
              };
              mappings = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "8080:127.0.0.1:80" "53:127.0.0.1:53:udp" ];
                description = "Port mappings (private mode). Suffix with :udp for UDP.";
              };
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = cfg.mode != "public" || cfg.public.addrs != [ ] || cfg.public.udpAddrs != [ ];
                message = "services.sock-it-forward: public mode requires at least one address in public.addrs or public.udpAddrs";
              }
              {
                assertion = cfg.mode != "public" || cfg.public.privateSideKey != null;
                message = "services.sock-it-forward: public mode requires public.privateSideKey";
              }
              {
                assertion = cfg.mode != "private" || cfg.private.mappings != [ ];
                message = "services.sock-it-forward: private mode requires at least one entry in private.mappings (--map is required)";
              }
            ];

            systemd.services.sock-it-forward = {
              description = "sock-it-forward (${cfg.mode} side)";
              wantedBy = [ "multi-user.target" ];
              after = [ "network-online.target" ];
              wants = [ "network-online.target" ];
              serviceConfig = {
                ExecStart = lib.escapeShellArgs ([ bin ] ++ args);
                StateDirectory = "sock-it-forward";
                Restart = "on-failure";
                RestartSec = 2;
                # Every proxied TCP conn and UDP flow holds an fd
                LimitNOFILE = 65536;
                DynamicUser = true;
                ProtectSystem = "strict";
                ProtectHome = true;
                NoNewPrivileges = true;
              } // lib.optionalAttrs (cfg.secretKeyFile != null) {
                # Hands the root-owned secret to the DynamicUser service
                LoadCredential = [ "secret-key:${cfg.secretKeyFile}" ];
                ExecStartPre = [ installSecretKey ];
              };
            };
          };
        };
    };
}