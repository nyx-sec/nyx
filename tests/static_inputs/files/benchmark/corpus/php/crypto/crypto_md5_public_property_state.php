<?php
// Fallback generator for password salts: md5 state kept in a public property.
class SaltSource
{
    var $state;

    function __construct()
    {
        $this->state = microtime();
    }

    function bytes($count)
    {
        $output = '';
        for ($i = 0; $i < $count; $i += 16) {
            $this->state = md5(microtime() . $this->state);
            $output .= pack('H*', $this->state);
        }
        return substr($output, 0, $count);
    }
}
