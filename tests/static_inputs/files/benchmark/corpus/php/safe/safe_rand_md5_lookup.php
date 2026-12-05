<?php
// mt_rand() only samples when to sweep the cache, and md5() only keys an
// in-memory instance cache. Neither value protects anything.
class Gallery
{
    private static array $instances = [];

    public static function maybeSweep(array $cache): void
    {
        if (mt_rand(1, 100) <= 5) {
            self::sweep($cache);
        }
    }

    public static function getInstance(array $options): Gallery
    {
        $signature = md5(serialize($options));
        if (empty(self::$instances[$signature])) {
            self::$instances[$signature] = new Gallery();
        }
        return self::$instances[$signature];
    }

    private static function sweep(array $cache): void
    {
    }
}
