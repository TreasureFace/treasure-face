//! End-to-end W6 exit-gate tests for the `tface` binary.

use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
const CLAIM_0: &str = r#"{"id":"6b62e49fd23a2bb504a9f6a2d6d2fb60747dd42408b3f332748ad74cfd5ac686","pubkey":"6930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:0"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","0"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:72FL2UshwCyGHmokw5swxRZkfFAwPjRyX8EHc2d5sjFbRhB3SdRDY7PizKbrxi9B3BHdgqiKRDKQZb6aH8Kj4oRf6nhj3x8"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"f857bd8dcfda6a3952071cb5952701e40ad67af8cba4e72cdc306864d4f85a0f3b77e2ec1b0c2d8cdf9fca0b427f19a1abc5ecf94db2b7b75a8c06458560f80d"}"#;
const CLAIM_1: &str = r#"{"id":"f3846ce30e24016b107419c6d71fd88409b8ac54a51f8abce9924eeed70f45fd","pubkey":"90999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:1"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","1"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:72WmtYSAsrUHTwxieNo9UYavqQ8egedVe9QTkzLNnvmiSsMCQLi8jdW1LyZG2Nni4tJorzg2i8WvgcGkS5vUTAoW7eDT7Zu"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"80f8b7dfbe4047bc44c8b1feed7ff9aa3f609db1b5b039ee93f1a0b5347a6ce8ea63510fbb84a0028aef3aac1d85d47fcbc17bc6e7b48794b51a7b6acf1cc3c8"}"#;
const CLAIM_2: &str = r#"{"id":"366628459dce3db884f0130963e8614d57fe2d04feb57ed52b7631efa51e4b4c","pubkey":"3c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:2"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","2"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:72nDkbzdpVyJe87gMfiLzfc71Z6FS2zsVAadux3fi8HqU3XMN413w9d2X9iDjfhub1Kz39dk13iSodSvaYkbHso18PvWw8a"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"74d1a0171efc51c68e06b3a121af337299fceb058799703efc8c3be7376e3463711f40309827fb4a2396058b790c639e0362cf3da42f4ab1bae5ef487ed8a195"}"#;
const CLAIM_3: &str = r#"{"id":"78475619a7481e481123de543b003d203a668e321b7c91940b577ae198b13758","pubkey":"407cba6352eaeb9354dc75ca26396785b27a85cfd4d58575de440902292d662a","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:3"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","3"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:733fcfZ6m9UKpJGe4xdYWndHBi3xixCPcBkp4ukxdKoxVDhWKmHy8bL3hKsBSxd778MADJbTHxuxved6jWTtD5K898YEkxj"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"6b73b5598a863a1e6cdcaf91d21e011d310567919692069b2b6113e2e5dd454186935908f6de34ce683f529a69eaf2a5027d2e7aae52bf4e4f041153199dab19"}"#;
const CLAIM_4: &str = r#"{"id":"da7d16b868d4d059d4e76eef1afce1a5bf024fdb42bb1a0fd0d1d338df8cc095","pubkey":"b21db47a75ceee5c010f69f66d48d5a017e4e2f46b47b496ddf03498c26e1cec","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:4"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","4"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73K7Uj7ZhnyLzURbnFYk2ueTMrWnqnuP7CvzDsUFYXL5WPsfHUatL7T4sW29AFYJdFNLPTZAat7V3foEgzJhJMgM9vp7Ps1"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"6bb2bf0a4b812202b5adf2a64ac1ff68f6d85f63928e298a638722dfc90ccf6db9609625c292713247ab3abee2043fb67fe41d99f49d579b2963da43bd649a7b"}"#;
const CLAIM_5: &str = r#"{"id":"e34ebffc6457bd452fa9067ed128dc2184d5f1dfe312d72adfd5f50b6f0b3ccc","pubkey":"e7e9acacbdb43fc9fb71a8db1536c0f866caa78def49f666fa121a6f7954bb01","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:5"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","5"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73aZLng2eSUNAeaZVYTwZ2fdVozdetBkLE7ANqBYTirCXa3pFBsoC9e63gB6sYTW9NPWZcWssoK1AgyQqx1zDZCUAiEjqsd"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"5c1944fbcc1a2eb0d81d59bf6f7bac01c2a3ea5700b27b0784fd983e6bd68e046d3714d7d091a20b79084fbc625df4bf86968e51a9b2a966fa4d7b1a951af516"}"#;
const CLAIM_6: &str = r#"{"id":"9a0cc214aad0b94701d9a7a8a4bf05fef5a61c4b604cce36f14679d2d3ed1c6d","pubkey":"a1384690b47b31647866845870eb25a349dc8529cb8a1dc746e25500ecb56308","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:6"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","6"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:73r1CrEVb5yPLpjXCqP959gofxxLwoPGTFHLXntqNvNKYkDyCuAiPfm7DrL4aqNhfVQgjmUbAiWXHhytKtvTe9T5BVhAM4x"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"367a23ea8b776b926c32f2273f0ce9e7c8cd98472455f1df95c1b950f5ca46ed5683d2e67dd6a9631d4be9a7b5d6713f09a269f1ae5adc31cbfaa41e0466a451"}"#;
const CLAIM_7: &str = r#"{"id":"a7a9f3b92b9e650caee4f4ce16c30ad61d0c0472292ab483a2d4839bdf029c00","pubkey":"1313016e9670deb49779c1b0c646d6a25a545712658f9781995f623bcd0d0b3d","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:7"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","7"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:747T4unxXjUQWztUv8JLbGhp9SuFRDyX4GTWgkc8J7tSZvQ8AcS9buY8Q2V2J8HuBcRruvSJTdi3QjA4UrdkZLyCCJrhY6n"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"6cf59e5725cdcf6925e90782ed38c22e036a388a4a3059ea2b83d1bd0e1cc57d9171737774ce420f877a6f135367dff79d713b0665f8edc6300402f7b7f4747b"}"#;
const CLAIM_8: &str = r#"{"id":"8315882d6753cffdc34a1ab67cf456e129a6bd9a9554bab79c70d7c3f0ab0467","pubkey":"1ff10be221c7b140505038042f5cc86530e9851a0e6c70ee16c18268768c2e02","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:8"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","8"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:74NtvyMRUNyRhB3SdRDY7PizKbrxi9B3BHdgqiKRDKQZb6aH8Kj4oRf9aCdz1RD6hjT365Q1kYuZX1WiSFhRCszuDAJRcgd"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"0521b32d837ca77fa6a3945fc0efe2f888c4b6bfc63737be0dbd78f9021548e8e50429b5f02eb4eda692d0258552b0d104a563e815cef7d46b080b3805b6ed2e"}"#;
const CLAIM_9: &str = r#"{"id":"21c0f8648e16c1a25a12d2de953ce89e33538faff997ffee6a32431d02956112","pubkey":"3ca6209deabc45e8fd40c8111cc4948c8d223e001c09aab2b2a978085e31a8bd","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:9"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","9"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:74eLo2utR2USsMCQLi8jdW1LyZG2Nni4tJorzg2i8WvgcGkS5vUTAoWAkNnwii8JDrUDGEMj3U75e2gtbDQi85X2Dxjj1jb"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"146fccf2d616a726f857597f3d5ed7901d9d94d9d1cecf6eca0bbef9436bbe8fd01c60439bc7f1b85600dfc942c7b1f5ae5cccdf43e142256103b8f2837282ca"}"#;
const CLAIM_10: &str = r#"{"id":"0de2e287a27ebef33018a3c8891cc13c1084f531c63055baaa5e3f3a00c190ff","pubkey":"18bb586dc109adf49ffb42e0ac293d2a2965e49a0a4900c2be776b426b7cbfde","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:10"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","10"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:74unf6UMMfyU3XMN413w9d2X9iDjfhub1Kz39dk13iSodSvaYkbHso1BvYwuS13VjyVPSPKSLPJXM3s4kB813H39EixZxk9"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"892546dc3c2e62a56bf19231ec59c1c6374d69cc408376263f6241e67294b9d04796849e53ed3f557f0af0a05c47e3099df5f5f2336181a0fbf40cb16737aa9f"}"#;
const CLAIM_11: &str = r#"{"id":"8aacfb4e524af966e9238ec662ac9d603ee083c654b2312508e589c7636d516b","pubkey":"6776bee20c9bf74c421e703c23a132f6dbdf6c882c7f6634b128e66820139db1","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:11"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","11"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:75BEXA2pJKUVDhWKmHy8bL3hKsBSxd778MADJbTHxuxved6jWTtD5K8D6j6s9HxhG6WZcYH9dJW3U53Eu8qHxUZGFYba6Ek"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"693d21f69002a9c288c71edf949d3ca00cb392e86084a3e972ad60a6cbe07cff1e2dbd9e5fb1b21f86809bdabc9795efe29a7d2b35244c2ff6f182ffe637d0d7"}"#;
const CLAIM_12: &str = r#"{"id":"c7c33bbef49369560c51da52534b2bf364e742a4122bf2ebe45ef09cd059be77","pubkey":"2bbe83ba1af230dc06a960207aacbe4cb50172058e7d51d1fcd589a18a1ad1b0","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:12"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","12"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:75SgPDbHExyWPsfHUatL7T4sW29AFYJdFNLPTZAat7V3foEgzJhJMgMEGuFprastnDXjnhErvDN5f6DR46Yasg5PGJcbRNq"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"27a5c44cd81ca7ee5a483dc77df2cfc28be0a313bb8007e9530edce59ace9f4decf3be429e41b5b2b885b69b608704a598ef5e526c49e96a787c6f3422ee1e4b"}"#;
const CLAIM_13: &str = r#"{"id":"2d1b066aeb69a8fc1307d0b5a43a98e9fdd2c94fc5eee3afa5d3858f4e63d43b","pubkey":"c87dffb27d4369bcf2fc3c75cf0b1b953348f1f041740b08ece2f4408daa118b","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:13"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","13"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:75i8FH9kBcUXa3pFBsoC9e63gB6sYTW9NPWZcWssoK1AgyQqx1zDZCUFT5QnZso6JLYuxrCaD8Zbn7PbD4FsnsbWH63bgjT"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"4fa1348071425430c7b8176bf64e6747d73469ba62272b308cdc712d29ae5e61cbdb0f0255ea086d02658f0050a9b6d84e3fb0bddb13ec94ebddec10277675d6"}"#;
const CLAIM_14: &str = r#"{"id":"d86827a01a352569db80ae49b7612807d789488784d68e52abdd9f79b1d0286e","pubkey":"270e391ee69790fc30cdaef1b36b03bda2676b178b0e18dc361e1fc48fcb50cf","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:14"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","14"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:75ya7LiD8FyYkDyCuAiPfm7DrL4aqNhfVQgjmUbAiWXHhytKtvTe9T5GdFZkHAiHpTa691AHUZmqZ8ZmN1yAi57dHq7YjN9"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"beeb14a69f5e6cf534db91c3ff781532d3339f4195cfe67dd94be81c23c12532afa82a00ce117299acd9a4e1479b5b80aeb64972b4c1f456ea994045a954e136"}"#;
const CLAIM_15: &str = r#"{"id":"4ce1568649f76d375a84bc44c11637193672b7e84efdb57dc3ef9fe54e97e5f5","pubkey":"50d1203e168650a52be58141df7b5be8e11f9c38e3ef76bffc9a8225039fcb97","created_at":1693103364,"kind":32031,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:15"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["superblock","0"],["shard","15"],["piece_range","0-22"],["commitment_root","a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"],["payout","monero:76F1yQGg4uUZvQ8AcS9buY8Q2V2J8HuBcRruvSJTdi3QjA4UrdkZLyCHoRihzTdVLabGKA7tDx9DQ9jwWygTdGdkJeKGKWr"],["rate_accepted","2"],["funded_through_round","99600"],["t","claim"]],"content":"","sig":"c0f959919e16a99be94c08b3aeae0cd6b36a250a516a0489163bb4565d5b5a660ef7c7611baab1a0153e20aaef69c2698ff58b730bd84534b24bb42c7cc6c1c6"}"#;
const CLAIMS: [&str; 16] = [
    CLAIM_0, CLAIM_1, CLAIM_2, CLAIM_3, CLAIM_4, CLAIM_5, CLAIM_6, CLAIM_7, CLAIM_8, CLAIM_9,
    CLAIM_10, CLAIM_11, CLAIM_12, CLAIM_13, CLAIM_14, CLAIM_15,
];
const ATTESTATION_FIXTURE: &str = r##"{"id":"cf429fec9f79fd8958c657e2826660bd716b384e8825546599d98f3d4dfa94d5","pubkey":"edabbd16b41c8371b92ef2f04c1185b4f03b6dcd52ba9b78d9d7c89c8f221145","created_at":1693103364,"kind":2032,"tags":[["d","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d:0:100000"],["archive","12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"],["shard","0"],["round","100000"],["drand_round","100000"],["t","attestation"]],"content":"{\"archive_btmh\":\"12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d\",\"challenge_count\":40,\"challenges\":[{\"block\":0,\"index\":0,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":1,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":2,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":3,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":4,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":5,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":6,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":7,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":8,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":9,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":10,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":11,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":12,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":13,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":14,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":15,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":16,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":17,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":18,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":19,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":20,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":21,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":22,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":23,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":24,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":25,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":26,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":27,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":28,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":29,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":30,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":31,\"kind\":\"sweep\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":32,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":33,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":34,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":35,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":36,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":37,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":38,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100},{\"block\":0,\"index\":39,\"kind\":\"spot\",\"passed\":true,\"piece\":0,\"response_time_ms\":100}],\"drand_round\":100000,\"operator_signature\":\"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\",\"passed_challenges\":40,\"round\":100000,\"round_passed\":true,\"schema\":\"treasureface.attestation-transcript.v1\",\"seed_sha256_hex\":\"81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b\",\"shard_index\":0}","sig":"832d89de6ba676f6a32d657f1ee2a30c89755f99ef625a89c07c072adb27be4aa3ca32dafb1ffe2c8c531fac73b5bc453028c4d99791634b2f1479df227c0d64"}"##;

fn tface(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_tface"))
        .args(args)
        .output()
}

fn run_ok(args: &[&str]) -> TestResult<String> {
    let out = tface(args)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!(
            "wanted success for {args:?}, code={:?}, stdout={stdout:?}, stderr={stderr:?}",
            out.status.code()
        )
        .into());
    }
    assert!(stderr.is_empty(), "unwanted stderr: {stderr}");
    Ok(stdout)
}

fn run_err(args: &[&str]) -> TestResult<(Option<i32>, String, String)> {
    let out = tface(args)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        return Err(
            format!("wanted failure for {args:?}, stdout={stdout:?}, stderr={stderr:?}").into(),
        );
    }
    Ok((out.status.code(), stdout, stderr))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tface-w6-{tag}-{}-{serial}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()).into())
}

fn write_text(dir: &TempDir, name: &str, text: &str) -> TestResult<String> {
    let path = dir.path().join(name);
    fs::write(&path, text)?;
    Ok(path_str(&path)?.to_owned())
}

fn claim_values(count: usize) -> TestResult<Vec<Value>> {
    CLAIMS
        .iter()
        .take(count)
        .map(|text| Ok(serde_json::from_str(text)?))
        .collect()
}

fn write_claims(dir: &TempDir, name: &str, count: usize) -> TestResult<(String, Vec<Value>)> {
    let claims = claim_values(count)?;
    let path = write_text(dir, name, &serde_json::to_string(&claims)?)?;
    Ok((path, claims))
}

fn write_facts(dir: &TempDir, name: &str, count: usize, shard_bytes: u64) -> TestResult<String> {
    let facts: Vec<Value> = (0..count)
        .map(|_| {
            json!({
                "shard_bytes": shard_bytes,
                "passed_rounds": 10,
                "total_rounds": 10,
                "asn": 64500,
                "provider_id": 1
            })
        })
        .collect();
    write_text(dir, name, &serde_json::to_string(&facts)?)
}

fn write_policy(
    dir: &TempDir,
    name: &str,
    claims: &[Value],
    monthly_cap: u64,
) -> TestResult<String> {
    let mut pairings = Vec::new();
    for claim in claims {
        let pubkey = claim
            .get("pubkey")
            .and_then(Value::as_str)
            .ok_or("claim missing pubkey")?;
        pairings.push(json!([ARCHIVE, pubkey]));
    }
    let policy = json!({
        "monthly_spend_cap_micro_usd": monthly_cap,
        "min_rate_micro_usd": 1_000_000,
        "max_rate_micro_usd": 3_000_000,
        "approved_pairings": pairings,
        "quorum": {
            "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d": {
                "min_distinct_asns": 1,
                "min_distinct_providers": 1
            }
        },
        "sub_minimum_policy": "round-up-within-cap"
    });
    write_text(dir, name, &serde_json::to_string(&policy)?)
}

fn maintainer_entry(pubkey_hex: &str, npub: &str) -> Value {
    json!({
        "legal_or_public_name": "Synthetic Maintainer",
        "github_handle": "synthetic-maintainer",
        "pubkey_hex": pubkey_hex,
        "npub": npub,
        "contact": "synthetic@example.invalid",
        "effective_date": "2026-12-20"
    })
}

fn active_maintainers(entries: Value) -> Value {
    json!({
        "schema": "treasureface.maintainers.v1",
        "status": "active",
        "publish_ready": true,
        "maintainers": entries,
        "d43_nip_pr_url": "https://example.invalid/nips/pr/1",
        "protocol_fee_bps": 0,
        "hard_gate_rule_3": {
            "requires_named_maintainer": true,
            "requires_d43_nip_pr": true
        }
    })
}

fn observation(observer: u64, asn: u32, count: u64, webseed: &str, independent: bool) -> Value {
    json!({
        "observer": observer,
        "asn": asn,
        "count": count,
        "webseed": webseed,
        "independent": independent
    })
}

fn write_observations(dir: &TempDir, name: &str, rounds: Value) -> TestResult<String> {
    write_text(dir, name, &json!({"rounds": rounds}).to_string())
}

fn read_mock_request(stream: &mut TcpStream) -> Result<Value, String> {
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut bounds = None;
    loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("request ended before body".to_string());
        }
        raw.extend_from_slice(&buffer[..read]);
        if bounds.is_none()
            && let Some(separator) = raw.windows(4).position(|window| window == b"\r\n\r\n")
        {
            let head = std::str::from_utf8(&raw[..separator]).map_err(|error| error.to_string())?;
            let mut content_length = None;
            for line in head.split("\r\n").skip(1) {
                if let Some((name, value)) = line.split_once(':')
                    && name == "Content-Length"
                {
                    content_length = Some(
                        value
                            .trim()
                            .parse::<usize>()
                            .map_err(|error| error.to_string())?,
                    );
                }
            }
            let length = content_length.ok_or("missing request content-length")?;
            let start = separator.checked_add(4).ok_or("request offset overflow")?;
            let end = start.checked_add(length).ok_or("request length overflow")?;
            bounds = Some((start, end));
        }
        if let Some((start, end)) = bounds
            && raw.len() >= end
        {
            let body = raw.get(start..end).ok_or("missing request body")?;
            return serde_json::from_slice(body).map_err(|error| error.to_string());
        }
    }
}

fn accept_with_timeout(listener: &TcpListener) -> Result<TcpStream, String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("mock accept timeout".to_string());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

struct MockRpc {
    endpoint: String,
    handle: JoinHandle<Result<Vec<Value>, String>>,
}

impl MockRpc {
    fn start(hashes: Vec<String>, fees: Vec<u64>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = listener.local_addr()?.to_string();
        let handle = thread::spawn(move || -> Result<Vec<Value>, String> {
            let mut captured = Vec::with_capacity(hashes.len());
            for index in 0..hashes.len() {
                let mut stream = accept_with_timeout(&listener)?;
                stream
                    .set_nonblocking(false)
                    .map_err(|error| error.to_string())?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|error| error.to_string())?;
                let request = read_mock_request(&mut stream)?;
                let id = request
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("mock request missing id")?;
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tx_hash": hashes[index].clone(),
                        "fee": fees[index]
                    }
                });
                let body = serde_json::to_vec(&response).map_err(|error| error.to_string())?;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(head.as_bytes())
                    .map_err(|error| error.to_string())?;
                stream.write_all(&body).map_err(|error| error.to_string())?;
                stream.flush().map_err(|error| error.to_string())?;
                captured.push(request);
            }
            Ok(captured)
        });
        Ok(Self { endpoint, handle })
    }

    fn finish(self) -> TestResult<Vec<Value>> {
        let result = self.handle.join().map_err(|_| "mock server join")?;
        match result {
            Ok(requests) => Ok(requests),
            Err(message) => Err(std::io::Error::other(message).into()),
        }
    }
}

#[test]
fn scan_is_deterministic_creates_persistent_index_and_classifies_four_tiers() -> TestResult {
    let temp = TempDir::new("scan")?;
    let data = temp.path().join("data");
    fs::create_dir_all(data.join("sub"))?;
    fs::write(data.join("b.txt"), b"abc")?;
    fs::write(data.join("a.txt"), b"hello")?;
    fs::write(data.join("sub/c.bin"), b"xy")?;
    let data_text = path_str(&data)?.to_owned();
    let db = temp.path().join("scan-index.redb");
    let db_text = path_str(&db)?.to_owned();

    let vulnerable = write_observations(
        &temp,
        "vulnerable.json",
        json!([{
            "round": 1,
            "reports": [
                observation(1, 64500, 0, "alive", false),
                observation(2, 64501, 0, "alive", false),
                observation(3, 64502, 0, "alive", false)
            ]
        }]),
    )?;
    let dead = write_observations(
        &temp,
        "dead.json",
        json!([
            {
                "round": 10,
                "reports": [
                    observation(1, 64500, 0, "missing", false),
                    observation(2, 64501, 0, "missing", false),
                    observation(3, 64502, 0, "missing", false)
                ]
            },
            {
                "round": 11,
                "reports": [
                    observation(1, 64500, 0, "missing", false),
                    observation(2, 64501, 0, "missing", false),
                    observation(3, 64502, 0, "missing", false)
                ]
            }
        ]),
    )?;
    let endangered = write_observations(
        &temp,
        "endangered.json",
        json!([
            {
                "round": 20,
                "reports": [
                    observation(1, 64500, 3, "alive", false),
                    observation(2, 64501, 3, "alive", false),
                    observation(3, 64502, 3, "alive", false)
                ]
            },
            {
                "round": 21,
                "reports": [
                    observation(1, 64500, 1, "alive", false),
                    observation(2, 64501, 1, "alive", false),
                    observation(3, 64502, 1, "alive", false)
                ]
            }
        ]),
    )?;
    let immortal = write_observations(
        &temp,
        "immortal.json",
        json!([{
            "round": 30,
            "reports": [
                observation(1, 64500, 6, "alive", true),
                observation(2, 64501, 6, "alive", true),
                observation(3, 64502, 6, "alive", true)
            ]
        }]),
    )?;

    let mut first_output = None;
    for (path, tier) in [
        (&vulnerable, "VULNERABLE"),
        (&dead, "DEAD"),
        (&endangered, "ENDANGERED"),
        (&immortal, "IMMORTAL"),
    ] {
        let output = run_ok(&["scan", &data_text, "--index", &db_text, "--classify", path])?;
        let parsed: Value = serde_json::from_str(&output)?;
        assert_eq!(parsed["schema"], "treasureface.scan.v1");
        assert_eq!(parsed["total_files"], 3);
        assert_eq!(parsed["total_bytes"], 10);
        assert_eq!(parsed["files"][0]["path"], "a.txt");
        assert_eq!(parsed["classification"]["tier"], tier);
        if tier == "DEAD" {
            assert_eq!(parsed["classification"]["wake_allowed"], true);
        }
        if first_output.is_none() {
            first_output = Some(output);
        }
    }
    let repeat = run_ok(&[
        "scan",
        &data_text,
        "--index",
        &db_text,
        "--classify",
        &vulnerable,
    ])?;
    assert_eq!(first_output.as_deref(), Some(repeat.as_str()));
    assert!(db.is_file());
    assert!(fs::metadata(&db)?.len() > 0);
    Ok(())
}

#[test]
fn probe_schedule_matches_wire_vector_and_verifies_signed_events() -> TestResult {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/wire");
    let beacon_path = path_str(&vectors.join("drand-quicknet-round-100000.json"))?.to_owned();
    let vector_path = path_str(&vectors.join("probe-schedule-round-100000.json"))?.to_owned();
    let vector_text = fs::read_to_string(&vector_path)?;
    let vector: Value = serde_json::from_str(&vector_text)?;
    let output = run_ok(&[
        "probe",
        "schedule",
        "--beacon",
        &beacon_path,
        "--manifest",
        &vector_path,
    ])?;
    let parsed: Value = serde_json::from_str(&output)?;
    assert_eq!(parsed["schema"], "treasureface.probe.schedule.v1");
    assert_eq!(parsed["drand_round"], 100000);
    assert_eq!(parsed["seed_sha256_hex"], vector["seed_sha256_hex"]);
    assert_eq!(parsed["piece_count"], 48);
    assert_eq!(
        parsed["challenges"],
        vector["standard_archive"]["challenges"]
    );

    let temp = TempDir::new("probe")?;
    let claim_path = write_text(&temp, "claim.json", CLAIMS[0])?;
    let claim_output = run_ok(&["probe", "verify-claim", &claim_path])?;
    let claim: Value = serde_json::from_str(&claim_output)?;
    assert_eq!(claim["schema"], "treasureface.probe.claim.v1");
    assert_eq!(claim["valid"], true);
    assert_eq!(claim["rail"], "xmr");
    assert_eq!(claim["shard_index"], 0);
    let mut tampered_claim: Value = serde_json::from_str(CLAIMS[0])?;
    tampered_claim["sig"] = Value::String("00".repeat(64));
    let tampered_claim_path =
        write_text(&temp, "tampered-claim.json", &tampered_claim.to_string())?;
    let (code, stdout, stderr) = run_err(&["probe", "verify-claim", &tampered_claim_path])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("verify-claim rejected"));

    let attestation_path = write_text(&temp, "attestation.json", ATTESTATION_FIXTURE)?;
    let attestation_output = run_ok(&["probe", "verify-attestation", &attestation_path])?;
    let attestation: Value = serde_json::from_str(&attestation_output)?;
    assert_eq!(attestation["schema"], "treasureface.probe.attestation.v1");
    assert_eq!(attestation["valid"], true);
    assert_eq!(attestation["passed_challenges"], 40);
    assert_eq!(attestation["round_passed"], true);
    let mut tampered_attestation: Value = serde_json::from_str(ATTESTATION_FIXTURE)?;
    tampered_attestation["sig"] = Value::String("00".repeat(64));
    let tampered_attestation_path = write_text(
        &temp,
        "tampered-attestation.json",
        &tampered_attestation.to_string(),
    )?;
    let (code, stdout, stderr) =
        run_err(&["probe", "verify-attestation", &tampered_attestation_path])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("verify-attestation rejected"));
    Ok(())
}

#[test]
fn pay_dry_run_builds_single_fifteen_payee_stagenet_transaction() -> TestResult {
    let temp = TempDir::new("pay15")?;
    let (claims_path, claims) = write_claims(&temp, "claims.json", 15)?;
    let facts_path = write_facts(&temp, "facts.json", 15, 4_000_000_000)?;
    let policy_path = write_policy(&temp, "policy.json", &claims, 10_000_000)?;
    let output = run_ok(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--dry-run",
    ])?;
    let parsed: Value = serde_json::from_str(&output)?;
    assert_eq!(parsed["schema"], "treasureface.pay.v1");
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["protocol_fee_bps"], 0);
    assert_eq!(parsed["network"], "stagenet");
    assert_eq!(parsed["total_micro_usd"], 360_000);
    assert_eq!(parsed["warnings"], json!([]));
    assert_eq!(parsed["preflight_warnings"], json!([]));
    assert!(parsed.get("responses").is_none());
    assert!(parsed.get("fee_drag_bps").is_none());
    let requests = parsed["requests"].as_array().ok_or("requests missing")?;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["id"], 1);
    assert_eq!(requests[0]["method"], "transfer");
    assert_eq!(requests[0]["params"]["do_not_relay"], true);
    let destinations = requests[0]["params"]["destinations"]
        .as_array()
        .ok_or("destinations missing")?;
    assert_eq!(destinations.len(), 15);
    for (index, destination) in destinations.iter().enumerate() {
        assert_eq!(destination["amount"], 70_588_235);
        let address = destination["address"].as_str().ok_or("address missing")?;
        assert!(!address.starts_with("monero:"));
        let claim: &Value = claims.get(index).ok_or("claim missing")?;
        let payout = claim["tags"]
            .as_array()
            .and_then(|tags| {
                tags.iter()
                    .find(|tag| tag[0] == "payout")
                    .and_then(|tag| tag[1].as_str())
            })
            .ok_or("payout missing")?;
        assert_eq!(payout, format!("monero:{address}"));
    }
    Ok(())
}

#[test]
fn pay_dry_run_sixteen_payees_splits_over_loopback_rpc_without_relay() -> TestResult {
    let temp = TempDir::new("pay16")?;
    let (claims_path, claims) = write_claims(&temp, "claims.json", 16)?;
    let facts_path = write_facts(&temp, "facts.json", 16, 4_000_000_000)?;
    let policy_path = write_policy(&temp, "policy.json", &claims, 10_000_000)?;
    let hash_one = "11".repeat(32);
    let hash_two = "22".repeat(32);
    let mock = MockRpc::start(
        vec![hash_one.clone(), hash_two.clone()],
        vec![56_470_588, 56_470_588],
    )?;
    let endpoint = mock.endpoint.clone();
    let out = tface(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--rpc",
        &endpoint,
        "--dry-run",
    ])?;
    let captured = mock.finish()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_str(&String::from_utf8(out.stdout)?)?;
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["protocol_fee_bps"], 0);
    assert_eq!(parsed["network"], "stagenet");
    assert_eq!(parsed["total_micro_usd"], 384_000);
    let requests = parsed["requests"].as_array().ok_or("requests missing")?;
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0]["params"]["destinations"]
            .as_array()
            .map(Vec::len),
        Some(15)
    );
    assert_eq!(
        requests[1]["params"]["destinations"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert!(requests.iter().all(
        |request| request["method"] == "transfer" && request["params"]["do_not_relay"] == true
    ));
    let responses = parsed["responses"].as_array().ok_or("responses missing")?;
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[0]["tx_hash"], hash_one);
    assert_eq!(responses[1]["tx_hash"], hash_two);
    assert_ne!(responses[0]["tx_hash"], responses[1]["tx_hash"]);
    assert_eq!(parsed["fee_drag_bps"], 1000);

    assert_eq!(captured.len(), 2);
    for (index, request) in captured.iter().enumerate() {
        assert_eq!(request["jsonrpc"], "2.0");
        assert_eq!(request["id"], index + 1);
        assert_eq!(request["method"], "transfer");
        assert_ne!(request["method"], "relay_tx");
        assert_eq!(request["params"]["do_not_relay"], true);
    }
    assert_eq!(
        captured[0]["params"]["destinations"]
            .as_array()
            .map(Vec::len),
        Some(15)
    );
    assert_eq!(
        captured[1]["params"]["destinations"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[test]
fn pay_m20_rejects_maintainer_custody_and_preflight_warns_below_floor() -> TestResult {
    let temp = TempDir::new("m20")?;
    let (claims_path, claims) = write_claims(&temp, "claims.json", 1)?;
    let facts_path = write_facts(&temp, "facts.json", 1, 4_000_000_000)?;
    let policy_path = write_policy(&temp, "policy.json", &claims, 1_000_000)?;
    let pubkey = claims[0]["pubkey"].as_str().ok_or("pubkey missing")?;
    let maintainers_path = write_text(&temp, "maintainers.json", &json!([pubkey]).to_string())?;
    let (code, stdout, stderr) = run_err(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--maintainers",
        &maintainers_path,
        "--dry-run",
    ])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("MaintainerCustodyForbidden"));

    let small_facts = write_facts(&temp, "small-facts.json", 1, 2_000_000_000)?;
    let output = run_ok(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &small_facts,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--dry-run",
    ])?;
    let parsed: Value = serde_json::from_str(&output)?;
    assert_eq!(parsed["total_micro_usd"], 20_000);
    let warnings = parsed["preflight_warnings"]
        .as_array()
        .ok_or("preflight warnings missing")?;
    assert!(warnings.iter().any(|warning| {
        warning
            .as_str()
            .is_some_and(|text| text.contains("shortfall"))
    }));
    Ok(())
}

#[test]
fn pay_accepts_governance_schema_maintainers_and_rejects_collision_or_malformed_entries()
-> TestResult {
    let temp = TempDir::new("maint-schema")?;
    let (claims_path, claims) = write_claims(&temp, "claims.json", 1)?;
    let facts_path = write_facts(&temp, "facts.json", 1, 4_000_000_000)?;
    let policy_path = write_policy(&temp, "policy.json", &claims, 1_000_000)?;
    let claim = claims.first().ok_or("claim missing")?;
    let claim_pubkey = claim
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or("pubkey missing")?;
    let disjoint_pubkey = "90999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555";
    let disjoint_npub = "npub1jzvemwl5xq6tl7ca65l2c845cvayagwy7j96tpw0mcurppq0q42swqhm8w";
    let disjoint = write_text(
        &temp,
        "maintainers-active.json",
        &active_maintainers(json!([maintainer_entry(disjoint_pubkey, disjoint_npub)])).to_string(),
    )?;
    let output = run_ok(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--maintainers",
        &disjoint,
        "--dry-run",
    ])?;
    let parsed: Value = serde_json::from_str(&output)?;
    assert_eq!(
        parsed.get("schema").and_then(Value::as_str),
        Some("treasureface.pay.v1")
    );
    assert_eq!(parsed.get("dry_run").and_then(Value::as_bool), Some(true));
    assert_eq!(
        parsed.get("protocol_fee_bps").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        parsed.get("total_micro_usd").and_then(Value::as_u64),
        Some(24_000)
    );
    assert_eq!(
        parsed
            .get("requests")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert!(parsed.get("responses").is_none());

    let colliding_npub = "npub1dyc0gmwsk9kcvm2e6yz54f3jnze4wjvu6xrzaut08a2lrjhuawpqt5jdch";
    let colliding = write_text(
        &temp,
        "maintainers-colliding.json",
        &active_maintainers(json!([maintainer_entry(claim_pubkey, colliding_npub)])).to_string(),
    )?;
    let (code, stdout, stderr) = run_err(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--maintainers",
        &colliding,
        "--dry-run",
    ])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("MaintainerCustodyForbidden"));

    let malformed_cases = [
        (
            json!([{"pubkey_hex": 123}]),
            "maintainers[0].pubkey_hex must be a string",
        ),
        (
            json!([{"legal_or_public_name": "Synthetic Maintainer"}]),
            "maintainers[0].pubkey_hex is required",
        ),
        (
            json!([{"pubkey_hex": "BAD"}]),
            "invalid maintainers[0].pubkey_hex",
        ),
    ];
    for (index, (entries, expected)) in malformed_cases.into_iter().enumerate() {
        let path = write_text(
            &temp,
            &format!("maintainers-malformed-{index}.json"),
            &active_maintainers(entries).to_string(),
        )?;
        let (code, stdout, stderr) = run_err(&[
            "pay",
            "--claims",
            &claims_path,
            "--facts",
            &facts_path,
            "--policy",
            &policy_path,
            "--xmr-rate-usd",
            "340",
            "--maintainers",
            &path,
            "--dry-run",
        ])?;
        assert_eq!(code, Some(2), "malformed case {index}");
        assert!(stdout.is_empty(), "malformed stdout {index}: {stdout}");
        assert!(
            stderr.contains(expected),
            "malformed stderr {index}: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn pay_fails_closed_without_dry_run_and_on_non_loopback_rpc() -> TestResult {
    let temp = TempDir::new("failclosed")?;
    let (claims_path, claims) = write_claims(&temp, "claims.json", 1)?;
    let facts_path = write_facts(&temp, "facts.json", 1, 4_000_000_000)?;
    let policy_path = write_policy(&temp, "policy.json", &claims, 1_000_000)?;
    let (code, stdout, stderr) = run_err(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
    ])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("requires --dry-run"));
    let (code, stdout, stderr) = run_err(&[
        "pay",
        "--claims",
        &claims_path,
        "--facts",
        &facts_path,
        "--policy",
        &policy_path,
        "--xmr-rate-usd",
        "340",
        "--rpc",
        "192.0.2.1:18082",
        "--dry-run",
    ])?;
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("loopback"));
    Ok(())
}
