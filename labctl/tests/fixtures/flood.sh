#!/usr/bin/env bash
head -c 3000000 /dev/zero | tr "\0" a | fold -w 100
