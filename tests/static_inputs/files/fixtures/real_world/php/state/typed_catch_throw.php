<?php
// catch (RuntimeException) does not take the InvalidArgumentException
// (a LogicException): it leaves with $fh open.
function read_header_typed(string $path): string {
    $fh = fopen($path, 'r');
    try {
        $line = fgets($fh);
        if ($line === false) {
            throw new InvalidArgumentException("empty file $path");
        }
    } catch (RuntimeException $e) {
        fclose($fh);
        throw $e;
    }
    fclose($fh);
    return $line;
}

// catch (\Throwable) takes every throw and closes $fh.
function read_header_catch_all(string $path): string {
    $fh = fopen($path, 'r');
    try {
        $line = fgets($fh);
        if ($line === false) {
            throw new InvalidArgumentException("empty file $path");
        }
    } catch (\Throwable $e) {
        fclose($fh);
        throw $e;
    }
    fclose($fh);
    return $line;
}
