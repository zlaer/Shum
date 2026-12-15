package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/M0Rf30/pkgformat/apk/adb"
)

func main() {
	root := flag.String("root", "", "staged package root")
	output := flag.String("output", "", "output APK path")
	name := flag.String("name", "", "package name")
	version := flag.String("version", "", "package version")
	arch := flag.String("arch", "", "package architecture")
	description := flag.String("description", "", "package description")
	license := flag.String("license", "MIT", "package license")
	var depends stringList
	flag.Var(&depends, "depends", "package dependency; may be repeated")
	flag.Parse()

	if *root == "" || *output == "" || *name == "" || *version == "" || *arch == "" {
		fatalf("root, output, name, version and arch are required")
	}
	files, err := adb.FilesFromDir(*root)
	if err != nil {
		fatalf("read staging root: %v", err)
	}
	if len(files) == 0 {
		fatalf("staging root contains no files")
	}
	// Windows does not retain Unix executable bits when files are copied into
	// the staging tree. Restore the install modes declared by OpenWrt's
	// INSTALL_BIN rules from their destination paths.
	for i := range files {
		if files[i].Mode.IsDir() {
			files[i].Mode = os.ModeDir | 0o755
		} else if files[i].Mode.IsRegular() {
			files[i].Mode = 0o644
			if hasDirPrefix(files[i].Name, "usr/bin/") || hasDirPrefix(files[i].Name, "etc/init.d/") ||
				hasDirPrefix(files[i].Name, "etc/hotplug.d/") || hasDirPrefix(files[i].Name, "usr/libexec/rpcd/") {
				files[i].Mode = 0o755
			}
		}
	}
	info := adb.Info{
		Name:        *name,
		Version:     *version,
		Arch:        *arch,
		Description: *description,
		License:     *license,
		Depends:     depends,
	}
	spec := &adb.Spec{Info: info, Files: files}
	if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil {
		fatalf("create output directory: %v", err)
	}
	out, err := os.Create(*output)
	if err != nil {
		fatalf("create output: %v", err)
	}
	_, writeErr := adb.WritePackage(out, spec, adb.WriteOptions{Compression: adb.Deflate})
	closeErr := out.Close()
	if writeErr != nil {
		_ = os.Remove(*output)
		fatalf("write APKv3 package: %v", writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(*output)
		fatalf("close APKv3 package: %v", closeErr)
	}
}

func hasDirPrefix(path, dir string) bool {
	return len(path) > len(dir) && path[:len(dir)] == dir
}

type stringList []string

func (s *stringList) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "apkpack: "+format+"\n", args...)
	os.Exit(1)
}
