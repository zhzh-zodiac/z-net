# Shared output handling for the macOS and Linux package builders.

package_resolve_path() {
  local path="$1" parent name
  if [[ -d "$path" ]]; then
    (cd -P -- "$path" && pwd -P)
    return
  fi
  if [[ -e "$path" || -L "$path" ]]; then
    echo "Expected a directory: $path" >&2
    return 1
  fi
  parent="$(package_resolve_path "$(dirname -- "$path")")" || return
  name="$(basename -- "$path")"
  case "$name" in
    .) printf '%s\n' "$parent" ;;
    ..) dirname -- "$parent" ;;
    *)
      path="${parent%/}/$name"
      if [[ -d "$path" ]]; then
        (cd -P -- "$path" && pwd -P)
      elif [[ -e "$path" || -L "$path" ]]; then
        echo "Expected a directory: $path" >&2
        return 1
      else
        printf '%s\n' "$path"
      fi
      ;;
  esac
}

package_validate_output() {
  local requested="$1" home
  while [[ "$requested" != / && "$requested" == */ ]]; do requested="${requested%/}"; done
  if [[ -L "$requested" ]]; then
    echo "Output must not be a symlink: $requested" >&2
    return 1
  fi
  package_target="$(package_resolve_path "$requested")" || return
  home="$(package_resolve_path "$HOME")" || return
  if [[ "$package_target" == / || "$home/" == "$package_target/"* ||
        "$repo_root/" == "$package_target/"* ||
        "$package_target/" == "$repo_root/.git/"* ]]; then
    echo "Unsafe output directory: $package_target" >&2
    return 1
  fi
}

package_cleanup() {
  if [[ -n "${package_temp:-}" ]]; then
    if [[ -e "$package_temp/previous/bundle" || -L "$package_temp/previous/bundle" ]]; then
      if [[ ! -e "$package_target" && ! -L "$package_target" ]]; then
        mv -- "$package_temp/previous/bundle" "$package_target" || { rmdir -- "$package_lock"; return 1; }
      else
        echo "Previous bundle preserved at $package_temp/previous/bundle" >&2
        rmdir -- "$package_lock"
        return
      fi
    fi
    rm -rf -- "$package_temp"
  fi
  rmdir -- "$package_lock"
}

package_stage() {
  local parent
  parent="$(dirname -- "$package_target")"
  mkdir -p -- "$parent"
  package_lock="$parent/.$(basename -- "$package_target").znet-package-lock"
  mkdir -- "$package_lock"
  trap package_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  package_temp="$(mktemp -d "$parent/.znet-package.XXXXXX")"
  out="$package_temp/staged/$(basename -- "$package_target")"
  mkdir -p -- "$out"
}

package_publish() {
  local previous="$package_temp/previous"
  mkdir -- "$previous"
  if [[ -e "$package_target" || -L "$package_target" ]]; then
    mv -- "$package_target" "$previous/bundle"
  fi
  if ! mv -- "$out" "$package_target"; then
    if [[ -e "$previous/bundle" || -L "$previous/bundle" ]]; then
      mv -- "$previous/bundle" "$package_target" || return
    fi
    return 1
  fi
  rm -rf -- "$previous"
  out="$package_target"
}
