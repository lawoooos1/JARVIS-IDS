<?php
// Include this from a PHP site after JARVIS-IDS is watching on port 8787.

register_shutdown_function(function () {
    $payload = json_encode([
        "src_ip" => $_SERVER["REMOTE_ADDR"] ?? "unknown",
        "path" => $_SERVER["REQUEST_URI"] ?? "/",
        "method" => $_SERVER["REQUEST_METHOD"] ?? "GET",
        "status" => http_response_code(),
        "bytes" => 0,
    ]);
    $context = stream_context_create([
        "http" => [
            "method" => "POST",
            "header" => "Content-Type: application/json\r\n",
            "content" => $payload,
            "timeout" => 1,
        ],
    ]);
    @file_get_contents("http://127.0.0.1:8787/event", false, $context);
});
