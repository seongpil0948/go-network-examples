//go:build !linux

/*
IPsec Stub (비 Linux 플랫폼용)
==============================
IPsec XFRM은 Linux 커널 기능이므로 macOS/Windows에서는 사용 불가합니다.

Go의 빌드 태그를 사용하여 플랫폼별 코드 분리:
- //go:build linux    → Linux에서만 컴파일
- //go:build !linux   → Linux가 아닌 경우에만 컴파일 (이 파일)

이렇게 하면 동일 패키지(main)에 두 개의 main() 함수가 있어도
빌드 시점에 하나만 선택되어 충돌하지 않습니다.
*/

package main

import "fmt"

func main() {
	// macOS/Windows 사용자에게 안내 메시지 출력
	fmt.Println("ipsec command is only supported on Linux (XFRM). Skipping.")
}
