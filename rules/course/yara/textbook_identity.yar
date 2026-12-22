// Exact identity of frozen textbook files, including supporting assets.

// Source inventory SHA-256: 8a6828084fb7260d8620f2378e693896d2c5514ffe501ab5196214ca9204cda0

import "hash"

rule PMA_ID_e55cfa92acc2fac8b3b41002ebbef343bfdb61abf876e9c713f323e143d5e451 : course exact_identity
{
    meta:
        course_files = "Chapter_10L/Lab10-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 28672 and hash.sha256(0, filesize) == "e55cfa92acc2fac8b3b41002ebbef343bfdb61abf876e9c713f323e143d5e451"
}

rule PMA_ID_d12a2c116a12993cfcf2f432a4fe53f8f6b3686e33ed8f7e8ff4628a37bd616e : course exact_identity
{
    meta:
        course_files = "Chapter_10L/Lab10-01.sys"
        evidence_type = "identity"
    condition:
        filesize == 3712 and hash.sha256(0, filesize) == "d12a2c116a12993cfcf2f432a4fe53f8f6b3686e33ed8f7e8ff4628a37bd616e"
}

rule PMA_ID_20bf5d516f3f3ef4c9453437211486b73d519ff97d8659851012adff8e84e0a9 : course exact_identity
{
    meta:
        course_files = "Chapter_10L/Lab10-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 32768 and hash.sha256(0, filesize) == "20bf5d516f3f3ef4c9453437211486b73d519ff97d8659851012adff8e84e0a9"
}

rule PMA_ID_d66e15eea51ebd4bfd13f8c97646253740b1e6a99328d22232fd01ae13ef5d05 : course exact_identity
{
    meta:
        course_files = "Chapter_10L/Lab10-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 24576 and hash.sha256(0, filesize) == "d66e15eea51ebd4bfd13f8c97646253740b1e6a99328d22232fd01ae13ef5d05"
}

rule PMA_ID_59d09b747441ed35e0fc0b5b352b4c66532f1fdd4646457a5ea972f067a55b30 : course exact_identity
{
    meta:
        course_files = "Chapter_10L/Lab10-03.sys"
        evidence_type = "identity"
    condition:
        filesize == 3584 and hash.sha256(0, filesize) == "59d09b747441ed35e0fc0b5b352b4c66532f1fdd4646457a5ea972f067a55b30"
}

rule PMA_ID_57d8d248a8741176348b5d12dcf29f34c8f48ede0ca13c30d12e5ba0384056d7 : course exact_identity
{
    meta:
        course_files = "Chapter_11L/Lab11-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 53248 and hash.sha256(0, filesize) == "57d8d248a8741176348b5d12dcf29f34c8f48ede0ca13c30d12e5ba0384056d7"
}

rule PMA_ID_df899256c4a9fc0e550c62b84ab9cb8acd8d18683f0a41c98ba83f0487d4766e : course exact_identity
{
    meta:
        course_files = "Chapter_11L/Lab11-02.dll"
        evidence_type = "identity"
    condition:
        filesize == 20480 and hash.sha256(0, filesize) == "df899256c4a9fc0e550c62b84ab9cb8acd8d18683f0a41c98ba83f0487d4766e"
}

rule PMA_ID_0493c7167ae07704ed41fe4d43333165f3167aca8547b6f1d2c67592eccc6fa2 : course exact_identity
{
    meta:
        course_files = "Chapter_11L/Lab11-02.ini"
        evidence_type = "identity"
    condition:
        filesize == 29 and hash.sha256(0, filesize) == "0493c7167ae07704ed41fe4d43333165f3167aca8547b6f1d2c67592eccc6fa2"
}

rule PMA_ID_f11fa868ac3dee1e5fbd985fe15ba6d34c7ec0abb47babe0d34a35514c49c86a : course exact_identity
{
    meta:
        course_files = "Chapter_11L/Lab11-03.dll"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "f11fa868ac3dee1e5fbd985fe15ba6d34c7ec0abb47babe0d34a35514c49c86a"
}

rule PMA_ID_bf023ff344efe2db0e0a963869368f0ef352764666bc368ad61b7a4c1d9f5975 : course exact_identity
{
    meta:
        course_files = "Chapter_11L/Lab11-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "bf023ff344efe2db0e0a963869368f0ef352764666bc368ad61b7a4c1d9f5975"
}

rule PMA_ID_0ea89a83b84b8d20e259bacb6b0d1b176c8327f097c54749ae832981f2a0095a : course exact_identity
{
    meta:
        course_files = "Chapter_12L/Lab12-01.dll"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "0ea89a83b84b8d20e259bacb6b0d1b176c8327f097c54749ae832981f2a0095a"
}

rule PMA_ID_1fb3c4a9109ef171fa67bdf90e67f09ef25b5a1d401dc20dc45cfccf1e4fbd99 : course exact_identity
{
    meta:
        course_files = "Chapter_12L/Lab12-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "1fb3c4a9109ef171fa67bdf90e67f09ef25b5a1d401dc20dc45cfccf1e4fbd99"
}

rule PMA_ID_ae8a1c7eb64c42ea2a04f97523ebf0844c27029eb040d910048b680f884b9dce : course exact_identity
{
    meta:
        course_files = "Chapter_12L/Lab12-02.exe, Chapter_3L/Lab03-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 53248 and hash.sha256(0, filesize) == "ae8a1c7eb64c42ea2a04f97523ebf0844c27029eb040d910048b680f884b9dce"
}

rule PMA_ID_9b683d2fda7ca7adcc043e4412271009a0e115ca55f9a718c385a3f46b57ae6b : course exact_identity
{
    meta:
        course_files = "Chapter_12L/Lab12-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 24576 and hash.sha256(0, filesize) == "9b683d2fda7ca7adcc043e4412271009a0e115ca55f9a718c385a3f46b57ae6b"
}

rule PMA_ID_e2aed4398e0178670d9678961ca89a0f15a3eac20f396bdf29de8ac66cb853fa : course exact_identity
{
    meta:
        course_files = "Chapter_12L/Lab12-04.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "e2aed4398e0178670d9678961ca89a0f15a3eac20f396bdf29de8ac66cb853fa"
}

rule PMA_ID_71a295247ba7419f9f9dea8098e6867182bb80f53c98eb0f59192a6557a51249 : course exact_identity
{
    meta:
        course_files = "Chapter_13L/Lab13-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 32768 and hash.sha256(0, filesize) == "71a295247ba7419f9f9dea8098e6867182bb80f53c98eb0f59192a6557a51249"
}

rule PMA_ID_598f21f1e6f4d5829ba8cfba19d361e09de510493df8472a605f46dbf7927030 : course exact_identity
{
    meta:
        course_files = "Chapter_13L/Lab13-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 32768 and hash.sha256(0, filesize) == "598f21f1e6f4d5829ba8cfba19d361e09de510493df8472a605f46dbf7927030"
}

rule PMA_ID_86054002565c929215b82615477652d24379b9119bc33ef7f41706ee7e125379 : course exact_identity
{
    meta:
        course_files = "Chapter_13L/Lab13-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 77824 and hash.sha256(0, filesize) == "86054002565c929215b82615477652d24379b9119bc33ef7f41706ee7e125379"
}

rule PMA_ID_6767fd66f28a1d39cb84f59e8a86b3ea99e22d204d2aac821e0d01ac232fba56 : course exact_identity
{
    meta:
        course_files = "Chapter_14L/Lab14-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 28672 and hash.sha256(0, filesize) == "6767fd66f28a1d39cb84f59e8a86b3ea99e22d204d2aac821e0d01ac232fba56"
}

rule PMA_ID_435be1c6e904836ad65f97f3eac4cbe19ee7ba0da48178fc7f00206270469165 : course exact_identity
{
    meta:
        course_files = "Chapter_14L/Lab14-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 6656 and hash.sha256(0, filesize) == "435be1c6e904836ad65f97f3eac4cbe19ee7ba0da48178fc7f00206270469165"
}

rule PMA_ID_a00c3277d9e56864d615441f41d5405216c1130107067094643a268b944b9c71 : course exact_identity
{
    meta:
        course_files = "Chapter_14L/Lab14-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "a00c3277d9e56864d615441f41d5405216c1130107067094643a268b944b9c71"
}

rule PMA_ID_1120d5ee34d2cd4519ea551cd4c8b1544b9a5993aba33774ffc854cec34001e1 : course exact_identity
{
    meta:
        course_files = "Chapter_15L/Lab15-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "1120d5ee34d2cd4519ea551cd4c8b1544b9a5993aba33774ffc854cec34001e1"
}

rule PMA_ID_20653de88265b4ab7b657de38e6585956368df037b66836008f8426f3e28cae6 : course exact_identity
{
    meta:
        course_files = "Chapter_15L/Lab15-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "20653de88265b4ab7b657de38e6585956368df037b66836008f8426f3e28cae6"
}

rule PMA_ID_b2a6e13fab9d8fa32acbfaa346f2987c35f7d7c0ba7547aa8524b20cde63773b : course exact_identity
{
    meta:
        course_files = "Chapter_15L/Lab15-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "b2a6e13fab9d8fa32acbfaa346f2987c35f7d7c0ba7547aa8524b20cde63773b"
}

rule PMA_ID_309217d8088871e09a7a03ee68ee46f60583a73945006f95021ec85fc1ec959e : course exact_identity
{
    meta:
        course_files = "Chapter_16L/Lab16-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 61440 and hash.sha256(0, filesize) == "309217d8088871e09a7a03ee68ee46f60583a73945006f95021ec85fc1ec959e"
}

rule PMA_ID_0c3031f630adc6cdd7b877fa1c2982909cde01dff612db5dd7df58cc778dd919 : course exact_identity
{
    meta:
        course_files = "Chapter_16L/Lab16-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 45056 and hash.sha256(0, filesize) == "0c3031f630adc6cdd7b877fa1c2982909cde01dff612db5dd7df58cc778dd919"
}

rule PMA_ID_f36de55cf09c24045f241d50519a2ff1e5578336d0e8426eeabe5b39162d9006 : course exact_identity
{
    meta:
        course_files = "Chapter_16L/Lab16-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "f36de55cf09c24045f241d50519a2ff1e5578336d0e8426eeabe5b39162d9006"
}

rule PMA_ID_d0ef331ed9272504be73801324701ce49793ebf2ec4b6ff70954a6508470d034 : course exact_identity
{
    meta:
        course_files = "Chapter_17L/findAntiVM.py"
        evidence_type = "identity"
    condition:
        filesize == 480 and hash.sha256(0, filesize) == "d0ef331ed9272504be73801324701ce49793ebf2ec4b6ff70954a6508470d034"
}

rule PMA_ID_14c0c9bef6830d139c36c1cea8f0ef1010e49373aad52c55f167e677ce4c6bd5 : course exact_identity
{
    meta:
        course_files = "Chapter_17L/Lab17-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "14c0c9bef6830d139c36c1cea8f0ef1010e49373aad52c55f167e677ce4c6bd5"
}

rule PMA_ID_7f26bcad404867f92ee0f3de9257758132b2ea06884f436e7900e820ddd6646a : course exact_identity
{
    meta:
        course_files = "Chapter_17L/Lab17-02.dll"
        evidence_type = "identity"
    condition:
        filesize == 134160 and hash.sha256(0, filesize) == "7f26bcad404867f92ee0f3de9257758132b2ea06884f436e7900e820ddd6646a"
}

rule PMA_ID_b3b4c065849c81d856558e9cf91e8cef5d481648fd8aa88cdda534ab6b75e988 : course exact_identity
{
    meta:
        course_files = "Chapter_17L/Lab17-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 45056 and hash.sha256(0, filesize) == "b3b4c065849c81d856558e9cf91e8cef5d481648fd8aa88cdda534ab6b75e988"
}

rule PMA_ID_2ac6635a26049d354c0c46243f6451e6594b130745a08c5a99e96a64fbbbec0f : course exact_identity
{
    meta:
        course_files = "Chapter_18L/Lab18-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 13824 and hash.sha256(0, filesize) == "2ac6635a26049d354c0c46243f6451e6594b130745a08c5a99e96a64fbbbec0f"
}

rule PMA_ID_7983a582939924c70e3da2da80fd3352ebc90de7b8c4c427d484ff4f050f0aec : course exact_identity
{
    meta:
        course_files = "Chapter_18L/Lab18-02.exe, Chapter_1L/Lab01-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 4752 and hash.sha256(0, filesize) == "7983a582939924c70e3da2da80fd3352ebc90de7b8c4c427d484ff4f050f0aec"
}

rule PMA_ID_b756a02776b6b33394b255ba99f4cc0379cccbe080f36fd80034a5a6e2ffaa3e : course exact_identity
{
    meta:
        course_files = "Chapter_18L/Lab18-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 12288 and hash.sha256(0, filesize) == "b756a02776b6b33394b255ba99f4cc0379cccbe080f36fd80034a5a6e2ffaa3e"
}

rule PMA_ID_b8a5d54e5b8ae63d8f59bb3b1c8782e76154093fea83708ae657184c922eee0e : course exact_identity
{
    meta:
        course_files = "Chapter_18L/Lab18-04.exe"
        evidence_type = "identity"
    condition:
        filesize == 30720 and hash.sha256(0, filesize) == "b8a5d54e5b8ae63d8f59bb3b1c8782e76154093fea83708ae657184c922eee0e"
}

rule PMA_ID_1936dec547377977d07b5f0bc75de537a6771ac5ed37190bb2e74e16a564b69d : course exact_identity
{
    meta:
        course_files = "Chapter_18L/Lab18_05.exe"
        evidence_type = "identity"
    condition:
        filesize == 8240 and hash.sha256(0, filesize) == "1936dec547377977d07b5f0bc75de537a6771ac5ed37190bb2e74e16a564b69d"
}

rule PMA_ID_12c25180a497e9f9544454332a29df45d1f8506dee485ed0026d9969af4afede : course exact_identity
{
    meta:
        course_files = "Chapter_19L/Lab19-01.bin"
        evidence_type = "identity"
    condition:
        filesize == 1342 and hash.sha256(0, filesize) == "12c25180a497e9f9544454332a29df45d1f8506dee485ed0026d9969af4afede"
}

rule PMA_ID_3ba837e827a5a20cf51ec82972b5e5fe028708932bfe1e58fd1224ef2fe5bb75 : course exact_identity
{
    meta:
        course_files = "Chapter_19L/Lab19-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 40960 and hash.sha256(0, filesize) == "3ba837e827a5a20cf51ec82972b5e5fe028708932bfe1e58fd1224ef2fe5bb75"
}

rule PMA_ID_216a1b095dbcf7099f3b91633d5b663554bda1363d8a6a31323a28d4328c380e : course exact_identity
{
    meta:
        course_files = "Chapter_19L/Lab19-03.pdf"
        evidence_type = "identity"
    condition:
        filesize == 50690 and hash.sha256(0, filesize) == "216a1b095dbcf7099f3b91633d5b663554bda1363d8a6a31323a28d4328c380e"
}

rule PMA_ID_731bfd83511c173d62f20920004ce8c0bf9b555b4213dc6ae0d9dd7a6fa0e887 : course exact_identity
{
    meta:
        course_files = "Chapter_19L/Lab19-03_sc.bin"
        evidence_type = "identity"
    condition:
        filesize == 802 and hash.sha256(0, filesize) == "731bfd83511c173d62f20920004ce8c0bf9b555b4213dc6ae0d9dd7a6fa0e887"
}

rule PMA_ID_5edacaca676c927246d9cf5706bb5917025ca8409c24e2af0953bbd2fcc4b8a4 : course exact_identity
{
    meta:
        course_files = "Chapter_19L/shellcode_launcher.exe"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "5edacaca676c927246d9cf5706bb5917025ca8409c24e2af0953bbd2fcc4b8a4"
}

rule PMA_ID_f50e42c8dfaab649bde0398867e930b86c2a599e8db83b8260393082268f2dba : course exact_identity
{
    meta:
        course_files = "Chapter_1L/Lab01-01.dll, Chapter_7L/Lab07-03.dll"
        evidence_type = "identity"
    condition:
        filesize == 163840 and hash.sha256(0, filesize) == "f50e42c8dfaab649bde0398867e930b86c2a599e8db83b8260393082268f2dba"
}

rule PMA_ID_58898bd42c5bd3bf9b1389f0eee5b39cd59180e8370eb9ea838a0b327bd6fe47 : course exact_identity
{
    meta:
        course_files = "Chapter_1L/Lab01-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "58898bd42c5bd3bf9b1389f0eee5b39cd59180e8370eb9ea838a0b327bd6fe47"
}

rule PMA_ID_c876a332d7dd8da331cb8eee7ab7bf32752834d4b2b54eaa362674a2a48f64a6 : course exact_identity
{
    meta:
        course_files = "Chapter_1L/Lab01-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 3072 and hash.sha256(0, filesize) == "c876a332d7dd8da331cb8eee7ab7bf32752834d4b2b54eaa362674a2a48f64a6"
}

rule PMA_ID_0fa1498340fca6c562cfa389ad3e93395f44c72fd128d7ba08579a69aaf3b126 : course exact_identity
{
    meta:
        course_files = "Chapter_1L/Lab01-04.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "0fa1498340fca6c562cfa389ad3e93395f44c72fd128d7ba08579a69aaf3b126"
}

rule PMA_ID_ab31c97033fa53c49eed995a1d8c70a8b5112bac5ff002a9bd5387da34b8ad9f : course exact_identity
{
    meta:
        course_files = "Chapter_20L/config.dat"
        evidence_type = "identity"
    condition:
        filesize == 144 and hash.sha256(0, filesize) == "ab31c97033fa53c49eed995a1d8c70a8b5112bac5ff002a9bd5387da34b8ad9f"
}

rule PMA_ID_e18cda6cdd07678b264b9c462b4c7ae31d522296b331767c492a51ea17403387 : course exact_identity
{
    meta:
        course_files = "Chapter_20L/Lab20-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 24576 and hash.sha256(0, filesize) == "e18cda6cdd07678b264b9c462b4c7ae31d522296b331767c492a51ea17403387"
}

rule PMA_ID_49d5cc85b8f66cdb238ed1d4bb46709b975f1627acfc934385271ed3be6f77d1 : course exact_identity
{
    meta:
        course_files = "Chapter_20L/Lab20-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 32768 and hash.sha256(0, filesize) == "49d5cc85b8f66cdb238ed1d4bb46709b975f1627acfc934385271ed3be6f77d1"
}

rule PMA_ID_d9ea48b83700f61cc63b43ffcc25e16fe71ec974f74b51bae238d56533cd132c : course exact_identity
{
    meta:
        course_files = "Chapter_20L/Lab20-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 86016 and hash.sha256(0, filesize) == "d9ea48b83700f61cc63b43ffcc25e16fe71ec974f74b51bae238d56533cd132c"
}

rule PMA_ID_42b610e7f4f0a0275ec3ede3895287e673c7cdad11fc352f86b1f2f7ed050fa0 : course exact_identity
{
    meta:
        course_files = "Chapter_21L/Lab21-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 38400 and hash.sha256(0, filesize) == "42b610e7f4f0a0275ec3ede3895287e673c7cdad11fc352f86b1f2f7ed050fa0"
}

rule PMA_ID_f82543bccf128322625e26c1f824246377c6fc25af55a4f859012b69b3d4e168 : course exact_identity
{
    meta:
        course_files = "Chapter_21L/Lab21-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 176128 and hash.sha256(0, filesize) == "f82543bccf128322625e26c1f824246377c6fc25af55a4f859012b69b3d4e168"
}

rule PMA_ID_eb84360ca4e33b8bb60df47ab5ce962501ef3420bc7aab90655fd507d2ffcedd : course exact_identity
{
    meta:
        course_files = "Chapter_3L/Lab03-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 7168 and hash.sha256(0, filesize) == "eb84360ca4e33b8bb60df47ab5ce962501ef3420bc7aab90655fd507d2ffcedd"
}

rule PMA_ID_5eced7367ed63354b4ed5c556e2363514293f614c2c2eb187273381b2ef5f0f9 : course exact_identity
{
    meta:
        course_files = "Chapter_3L/Lab03-02.dll"
        evidence_type = "identity"
    condition:
        filesize == 24065 and hash.sha256(0, filesize) == "5eced7367ed63354b4ed5c556e2363514293f614c2c2eb187273381b2ef5f0f9"
}

rule PMA_ID_6ac06dfa543dca43327d55a61d0aaed25f3c90cce791e0555e3e306d47107859 : course exact_identity
{
    meta:
        course_files = "Chapter_3L/Lab03-04.exe, Chapter_9L/Lab09-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 61440 and hash.sha256(0, filesize) == "6ac06dfa543dca43327d55a61d0aaed25f3c90cce791e0555e3e306d47107859"
}

rule PMA_ID_eb1079bdd96bc9cc19c38b76342113a09666aad47518ff1a7536eebff8aadb4a : course exact_identity
{
    meta:
        course_files = "Chapter_5L/Lab05-01.dll"
        evidence_type = "identity"
    condition:
        filesize == 134085 and hash.sha256(0, filesize) == "eb1079bdd96bc9cc19c38b76342113a09666aad47518ff1a7536eebff8aadb4a"
}

rule PMA_ID_c274feb297e0044e21c7ca3edda95ed60f86ab6a87cdf8ce571a5143b913af08 : course exact_identity
{
    meta:
        course_files = "Chapter_5L/Lab05-01.py"
        evidence_type = "identity"
    condition:
        filesize == 145 and hash.sha256(0, filesize) == "c274feb297e0044e21c7ca3edda95ed60f86ab6a87cdf8ce571a5143b913af08"
}

rule PMA_ID_fe30f280b1d0a5e9cef3324c2e8677f55a6202599d489170ece125f3cd843a03 : course exact_identity
{
    meta:
        course_files = "Chapter_6L/Lab06-01.exe"
        evidence_type = "identity"
    condition:
        filesize == 40960 and hash.sha256(0, filesize) == "fe30f280b1d0a5e9cef3324c2e8677f55a6202599d489170ece125f3cd843a03"
}

rule PMA_ID_b71777edbf21167c96d20ff803cbcb25d24b94b3652db2f286dcd6efd3d8416a : course exact_identity
{
    meta:
        course_files = "Chapter_6L/Lab06-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 40960 and hash.sha256(0, filesize) == "b71777edbf21167c96d20ff803cbcb25d24b94b3652db2f286dcd6efd3d8416a"
}

rule PMA_ID_75eb05679a0a988dddf8badfc6d5996cc7e372c73e1023dde59efbaab6ece655 : course exact_identity
{
    meta:
        course_files = "Chapter_6L/Lab06-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 40960 and hash.sha256(0, filesize) == "75eb05679a0a988dddf8badfc6d5996cc7e372c73e1023dde59efbaab6ece655"
}

rule PMA_ID_cce96e5cb884c565c75960c41f53a7b56cef1a3ff5b9893cd81c390fd0c35ef3 : course exact_identity
{
    meta:
        course_files = "Chapter_6L/Lab06-04.exe"
        evidence_type = "identity"
    condition:
        filesize == 40960 and hash.sha256(0, filesize) == "cce96e5cb884c565c75960c41f53a7b56cef1a3ff5b9893cd81c390fd0c35ef3"
}

rule PMA_ID_bdf941defbc52b03de3485a5eb1c97e64f5ac0f54325e8cb668c994d3d8c9c90 : course exact_identity
{
    meta:
        course_files = "Chapter_7L/Lab07-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "bdf941defbc52b03de3485a5eb1c97e64f5ac0f54325e8cb668c994d3d8c9c90"
}

rule PMA_ID_3475ce2e4aaa555e5bbd0338641dd411c51615437a854c2cb24b4ca2c048791a : course exact_identity
{
    meta:
        course_files = "Chapter_7L/Lab07-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 16384 and hash.sha256(0, filesize) == "3475ce2e4aaa555e5bbd0338641dd411c51615437a854c2cb24b4ca2c048791a"
}

rule PMA_ID_0c98769e42b364711c478226ef199bfbba90db80175eb1b8cd565aa694c09852 : course exact_identity
{
    meta:
        course_files = "Chapter_7L/Lab07_01.exe"
        evidence_type = "identity"
    condition:
        filesize == 24576 and hash.sha256(0, filesize) == "0c98769e42b364711c478226ef199bfbba90db80175eb1b8cd565aa694c09852"
}

rule PMA_ID_5ac89a17fc6225416cde2c3935c277fa9b9db51f5690285e7d565d04719abdce : course exact_identity
{
    meta:
        course_files = "Chapter_9L/DLL1.dll"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "5ac89a17fc6225416cde2c3935c277fa9b9db51f5690285e7d565d04719abdce"
}

rule PMA_ID_9151b583754221ae1bf764d24edfd7c3a4c0377b4118d4d0e13615124059de8c : course exact_identity
{
    meta:
        course_files = "Chapter_9L/DLL2.dll"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "9151b583754221ae1bf764d24edfd7c3a4c0377b4118d4d0e13615124059de8c"
}

rule PMA_ID_2ec8e8f63f298da249268cb6ea347934d200ed75c06886f4f310f4e14d6ebecc : course exact_identity
{
    meta:
        course_files = "Chapter_9L/DLL3.dll"
        evidence_type = "identity"
    condition:
        filesize == 49152 and hash.sha256(0, filesize) == "2ec8e8f63f298da249268cb6ea347934d200ed75c06886f4f310f4e14d6ebecc"
}

rule PMA_ID_f153dfacec09dd69809c3bbf68270a38ee3701f44220c7bf181c14a68c138133 : course exact_identity
{
    meta:
        course_files = "Chapter_9L/Lab09-02.exe"
        evidence_type = "identity"
    condition:
        filesize == 24576 and hash.sha256(0, filesize) == "f153dfacec09dd69809c3bbf68270a38ee3701f44220c7bf181c14a68c138133"
}

rule PMA_ID_1fc6a471b2a46cd882246d5bdc9d5954bf8efacf68b4e549a9756e6616848884 : course exact_identity
{
    meta:
        course_files = "Chapter_9L/Lab09-03.exe"
        evidence_type = "identity"
    condition:
        filesize == 36864 and hash.sha256(0, filesize) == "1fc6a471b2a46cd882246d5bdc9d5954bf8efacf68b4e549a9756e6616848884"
}
