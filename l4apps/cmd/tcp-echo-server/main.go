package main

// TCP Echo Server
// ================
// 클라이언트가 보낸 데이터를 그대로 돌려보내는 서버
// 테스트: echo "hello" | nc localhost 9000

import (
	"io"
	"log"
	"net"
)

func main() {
	// TCP 9000 포트에서 수신 대기
	ln, err := net.Listen("tcp", ":9000")
	if err != nil {
		log.Fatal(err)
	}
	log.Println("TCP echo server listening on :9000")

	// 무한 루프로 클라이언트 연결 수락
	for {
		c, err := ln.Accept() // 새 클라이언트 연결 대기 (blocking)
		if err != nil {
			log.Println("accept:", err)
			continue
		}

		// 각 클라이언트를 별도 goroutine에서 처리 (동시 접속 지원)
		go func(conn net.Conn) {
			defer conn.Close()

			// Echo 로직: conn에서 읽은 데이터를 conn으로 다시 씀
			// io.Copy(dst, src) - src → dst로 데이터 복사
			// conn이 src이자 dst이므로 "받은 그대로 돌려보냄"
			//
			// 내부 동작:
			// 1. conn.Read()로 클라이언트 데이터 읽기
			// 2. conn.Write()로 동일 데이터 클라이언트에게 전송
			// 3. EOF(연결 종료)까지 반복
			io.Copy(conn, conn)
		}(c)
	}
}
