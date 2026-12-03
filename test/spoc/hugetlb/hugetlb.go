//go:build linux

/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package hugetlb maps a huge page for the spoc e2e tests and their demo
// binary.
package hugetlb

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Size returns the default huge page size in bytes, Hugepagesize of
// /proc/meminfo, like 2 MiB on amd64 or 512 MiB on arm64 with 64K pages.
func Size() (int, error) {
	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, fmt.Errorf("read meminfo: %w", err)
	}

	return parseSize(meminfo)
}

func parseSize(meminfo []byte) (int, error) {
	scanner := bufio.NewScanner(bytes.NewReader(meminfo))
	for scanner.Scan() {
		value, ok := strings.CutPrefix(scanner.Text(), "Hugepagesize:")
		if !ok {
			continue
		}

		kib, ok := strings.CutSuffix(strings.TrimSpace(value), " kB")
		if !ok {
			return 0, fmt.Errorf("unexpected Hugepagesize %q", value)
		}

		size, err := strconv.Atoi(kib)
		if err != nil || size <= 0 {
			return 0, fmt.Errorf("unexpected Hugepagesize %q", value)
		}

		return size * 1024, nil
	}

	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan meminfo: %w", err)
	}

	return 0, errors.New("no Hugepagesize in meminfo, the kernel has no huge pages")
}

// Map maps one anonymous huge page of the default size. Unmap it with
// syscall.Munmap, which needs the whole huge page: a hugetlb mapping cannot
// be split.
func Map() ([]byte, error) {
	size, err := Size()
	if err != nil {
		return nil, err
	}

	page, err := syscall.Mmap(-1, 0, size,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_HUGETLB)
	if err != nil {
		return nil, fmt.Errorf("map a huge page of %d bytes: %w", size, err)
	}

	return page, nil
}
