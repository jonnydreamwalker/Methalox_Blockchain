// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Tests for the Ethereum Lampstand verifier: real mainnet header golden vectors, strict RLP
//! canonicality, header-chain linkage, confirmation depth and reorgs, MPT receipt proofs,
//! receipt decoding, stamp extraction, equivocation, and proptests.

use methalox_lamp_eth::chain::{EthChainConfig, EthHeaderChain, HeaderStatus};
use methalox_lamp_eth::error::LampEthError;
use methalox_lamp_eth::header::{keccak256, EthHeader, Hash32, EMPTY_TRIE_ROOT};
use methalox_lamp_eth::mpt::{
    decode_hex_prefix, decode_proof_list, index_key, verify_mpt_proof, verify_receipt_proof,
};
use methalox_lamp_eth::receipt::{decode_receipt, Log, ReceiptStatus};
use methalox_lamp_eth::rlp::{
    decode, decode_u64, decode_with_limits, encode_bytes, encode_list, encode_u64, DecodeLimits,
    RlpItem,
};
use methalox_lamp_eth::stamp::{
    decode_stamp_payload, encode_stamp_payload, stamp_from_logs, DemiurgeStamp, Position,
    RecordOutcome, StampConfig, StampLog, StampProof, StampVerdict,
};
use proptest::prelude::*;

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

fn h32(s: &str) -> Hash32 {
    let v = hx(s);
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    o
}

/// (header RLP, block hash, number, field count), rebuilt from public RPC block data and
/// checked against the block hash the network reports.
const MAINNET_HEADERS: &[(&str, &str, u64, usize)] = &[
    // mainnet block 0, 15 fields
    ("f90214a00000000000000000000000000000000000000000000000000000000000000000a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347940000000000000000000000000000000000000000a0d7f8974fb5ac78d9ac099b9ad5018bedc2ce0a72dad1827a1709da30580f0544a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000850400000000808213888080a011bbe8db4e347b4e8c937c1c8370e4b5ed33adb3db69cbdb7a38e1e50b1b82faa00000000000000000000000000000000000000000000000000000000000000000880000000000000042", "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3", 0, 15),
    // mainnet block 1, 15 fields
    ("f90211a0d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d493479405a56e2d52c817161883f50c441c3228cfe54d9fa0d67e4d450343046425ae4271474353857ab860dbc0a1dde64b41b5cd3a532bf3a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b90100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008503ff80000001821388808455ba422499476574682f76312e302e302f6c696e75782f676f312e342e32a0969b900de27b6ac6a67742365dd65f55a0526c41fd18e1b16f1a1215c2e66f5988539bd4979fef1ec4", "88e96d4537bea4d9c05d12549907b32561d3bf31f45aae734cdc119f13406cb6", 1, 15),
    // mainnet block 2, 15 fields
    ("f90218a088e96d4537bea4d9c05d12549907b32561d3bf31f45aae734cdc119f13406cb6a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794dd2f1e6e498202e86d8f5442af596580a4f03c2ca04943d941637411107494da9ec8bc04359d731bfd08b72b4d0edcbd4cd2ecb341a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b90100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008503ff00100002821388808455ba4241a0476574682f76312e302e302d30636463373634372f6c696e75782f676f312e34a02f0790c5aa31ab94195e1f6443d645af5b75c46c04fbf9911711198a0ce8fdda88b853fa261a86aa9e", "b495a1d7e6663152ae92708da4843337b958146015a2802f4193a410044698c9", 2, 15),
    // mainnet block 3, 15 fields
    ("f90218a0b495a1d7e6663152ae92708da4843337b958146015a2802f4193a410044698c9a06b17b938c6e4ef18b26ad81b9ca3515f27fd9c4e82aac56a1fd8eab288785e41945088d623ba0fcf0131e0897a91734a4d83596aa0a076ab0b899e8387436ff2658e2988f83cbf1af1590b9fe9feca3714f8d1824940a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421b90100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008503fe802ffe03821388808455ba4260a0476574682f76312e302e302d66633739643332642f6c696e75782f676f312e34a065e12eec23fe6555e6bcdb47aa25269ae106e5f16b54e1e92dcee25e1c8ad037882e9344e0cbde83ce", "3d6122660cc824376f11ee842f83addc3525e2dd6756b9bcf0affa6aa88cf741", 3, 15),
    // mainnet block 46147, 15 fields
    ("f90208a05a41d0e66b4120775176c09fcf39e7c0520517a13d2b57b18d33d342df038bfca01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794e6a7a1d47ff21b6321162aea7c6cb457d5476bcaa00e0df2706b0a4fb8bd08c9246d472abbe850af446405d9eba1db41db18b4a169a04513310fcb9f6f616972a3b948dc5d547f280849a87ebb5af0191f98b87be598a0fe2bf2a941abf41d72637e5b91750332a30283efd40c424dc522b77e6f0ed8c4b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000860153886c1bbd82b44382520b8252088455c426598b657468706f6f6c2e6f7267a0b48c515a9dde8d346c3337ea520aa995a4738bb595495506125449c1149d6cf488ba4f8ecd18aab215", "4e3a3754410177e6937ef1f84bba68ea139e8d1a2258c5f85db9f1cd715a1bdd", 46147, 15),
    // mainnet block 12965000, 16 fields
    ("f9021fa03de6bb3849a138e6ab0b83a3a00dc7433f1e83f7fd488e4bba78f2fe2631a633a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347947777788200b672a42421017f65ede4fc759564c8a041cf6e8e60fd087d2b00360dc29e5bfb21959bce1f4c242fd1ad7c4da968eb87a0dfcb68d3a3c41096f4a77569db7956e0a0e750fad185948e54789ea0e51779cba08a8865cd785e2e9dfce7da83aca010b10b9af2abbd367114b236f149534c821db9010024e74ad77d9a2b27bdb8f6d6f7f1cffdd8cfb47fdebd433f011f7dfcfbb7db638fadd5ff66ed134ede2879ce61149797fbcdf7b74f6b7de153ec61bdaffeeb7b59c3ed771a2fe9eaed8ac70e335e63ff2bfe239eaff8f94ca642fdf7ee5537965be99a440f53d2ce057dbf9932be9a7b9a82ffdffe4eeee1a66c4cfb99fe4540fbff936f97dde9f6bfd9f8cefda2fc174d23dfdb7d6f7dfef5f754fe6a7eec92efdbff779b5feff3beafebd7fd6e973afebe4f5d86f3aafb1f73bf1e1d0cdd796d89827edeffe8fb6ae6d7bf639ec5f5ff4c32f31f6b525b676c7cdf5e5c75bfd5b7bd1928b6f43aac7fa0f6336576e5f7b7dfb9e8ebbe6f6efe2f9dfe8b3f56871b81c1fe05b21883c5d4888401ca35428401ca262984610bdaa69768747470733a2f2f7777772e6b7279707465782e6f7267a09620b46a81a4795cf4449d48e3270419f58b09293a5421205f88179b563f815a88b223da049adf2216843b9aca00", "9b83c12c69edb74f6c8dd5d052765c1adf940e320bd1291696e6fa07829eee71", 12965000, 16),
    // mainnet block 15537393, 16 fields
    ("f9021ba02b3ea3cd4befcab070812443affb08bf17a91ce382c714a536ca3cacab82278ba01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794829bd824b016326a401d083b33d092293333a830a04919dafa6ac8becfbbd0c2808f6c9511a057c21e42839caff5dfb6d3ef514951a0dd5eec02b019ff76e359b09bfa19395a2a0e97bc01e70d8d5491e640167c96a8a0baa842cfd552321a9c2450576126311e071680a1258032219c6490b663c1dab8b90100000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000800000000000000000000000080000000000000000000000000000000000000000000000000200000000000000000008000000000040000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000084000000000010020000000000000000000000000000000000020000000200000000200000000000000000000000000000000000000000400000000000000000000000008727472e1db3626a83ed14f18401c9c3808401c9a205846322c96292e4b883e5bda9e7a59ee4bb99e9b1bc460021a04cbec03dddd4b939730a7fe6048729604d4266e82426d472a2b2024f3cc4043f8862a3ee77461d4fc9850a1a4e5f06", "55b11b918355b1ef9c5db810302ebad0bf2544255b530cdce90674d5887bb286", 15537393, 16),
    // mainnet block 15537394, 16 fields
    ("f90202a055b11b918355b1ef9c5db810302ebad0bf2544255b530cdce90674d5887bb286a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794eee27662c2b8eba3cd936a23f039f3189633e4c8a040c07091e16263270f3579385090fea02dd5f061ba6750228fcc082ff762fda7a01ea1746468686159ce730c1cc49a886721244e5d1fa9a06d6d4196b6f013c82ca0928073fb98ce316265ea35d95ab7e2e1206cecd85242eb841dbbcc4f568fca4bb90100ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8083ed14f28401c9c3808401c9811e846322c97380a0a86c2e601b6c44eb4848f7d23d9df3113fbcac42041c49cbed5000cb4f118777880000000000000000850b5d68e0a3", "56a9bb0302da44b8c0b3df540781424684c3af04d0b7a38d72842b762076a664", 15537394, 16),
    // mainnet block 17034869, 16 fields
    ("f90213a08514dc16265e910acc5d6d776f55c9cfbcec1320c816546415dc35b021801f63a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347941f9090aae28b8a3dceadf281b0f12828e676c326a08b8da1a447bed1a4019708ea1e4114383d42f40e1f6e85c21889b6fbcffdd295a0749c345c3827e94c7fcd112a367a723f872b01b66daf39e7acfbcaca0a69f0eca0ac8092ad7a39a1b0742cc306986283e68ee91c45ee470094e8bc2bd3d222494fb9010000a020c54d40c941102b81a7be3423b30060490380108f903083522294d883205996911ae1c0802852900b60d60e81a086cd11508843f80552f4538481767145080412004b04992a691b520802c488f8a34002b0354e180348085c4480604da0926020704a0342138ec0722d40f019e1a41c2c555813150042c1c2d0803c1902180083c00701045004408a510b0286720c60cc815169100884132651e21a1c288a08015880026400699041d0551615e48495e86460a38d0a052a1c843108765144f2c026c400da196d0d0d245603f0624008528301ca0a1ce123002b5020e034485ca3090a0640804c5495dc639528208f636032593a08cc724898138cb120b280840103ee758401c9c3808380f0ca846437304b917273796e632d6275696c6465722e78797aa0c5ceca9075886de0874fadb93a6d790cd4aff9f4becb2c69d354128da0d5efb288000000000000000085046d9a8492", "c2558f8143d5f5acb8382b8cb2b8e2f1a10c8bdfeededad850eaca048ed85d8f", 17034869, 16),
    // mainnet block 17034870, 17 fields
    ("f9023da0c2558f8143d5f5acb8382b8cb2b8e2f1a10c8bdfeededad850eaca048ed85d8fa01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794388c818ca8b9251b393131c08a736a67ccb19297a07fd42f5027bc18315b3781e65f19e4c8828fd5c5fce33410f0fb4fea0b65541fa06f235d618461c08943aa5c23cc751310d6177ab8a9b9a7b66ffa637d988680e6a0e0ac34bafdd757bcca2dea27a3fc5870dd0836998877e29361c1fc55e19416ecb90100b06769bc11f4d7a51a3bc4bed59367b75c32d1bd79e5970e73732ac0eed0251af0e2abc8811fc1b4c5d45a4a4eb5c5af9e73cc9a8be6ace72faadc03536d6b69fcdf80116fd89f7efbdbf38ff957e8f6ae83ccac60cf4b7c8b1c9487bebfa8ed6e42297e17172d5b678dd3f283b22f49bbf4a0565eb93d9d797b2f9a0adaff9813af53d6fffa71d5a6fb056ab73ca87659dc97c19f99839c6c3138e527161b4dfee8b1f64d42f927abc745f3ff168e8e9510e2e079f4868ba8ff94faf37c9a7947a43c1b4c931dfbef88edeb2d7ede5ceaebc85095cfbbd206646def0138683b687fa63fdf22898260d616bc714d698bc5748c7a5bff0a4a32dd797596a794a080840103ee768401c9c3808401c9bfe2846437306f99d883010b05846765746888676f312e32302e32856c696e7578a0812ed704cc408c435c7baa6e86296c1ac654a139ae8c4a26d6460742b951d4f988000000000000000085042fbae6d5a056e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421", "e22c56f211f03baadcc91e4eb9a24344e6848c5df4473988f893b58223f5216c", 17034870, 17),
    // mainnet block 19426586, 17 fields
    ("f9023ba04fcd7915716bdcf8ba963e591577721000dd2bf7ef81f412d8f72f8146783909a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794e94f1fa4f27d9d288ffea234bb62e1fbc086ca0ca033e670fd10cbfcc83ac2ccd320628a0c9f675eff1d77c090d4dc709c329a0fdca0d3a2720a46c43f41eced8190fef8abbb9e1683e7151ee9d4df1a65cd6eca04f8a0896e3488a7c774293b15e2d0ccd1f9f9af135c8b6c4ab2eb68d3c854f1fe7567b90100326b545af359d63d510247b0805396203041051438628490042981210df844d43306d109e8cc0461fae87e16492a834853998660d8a2698f03076326582c28810a07d53c41415e8ffcc2e00b893162e600d91bd595640b710960c45081e4da801382d03c266e20a6b1ccd15285102e412c4a0866a1362589b12f4154624d82040a18b27102b4346c95c45558eb4183651041aca1ef85888d4a7905f0f2d0ac8aeaca11711a0269838237d8c69a392d60878d8d1b2853040b01b1618c989e96744efc2033a4dce2602e600aa45039954f6940a4b358194814e0b0938b5b25724ce6ffb9498e913ec293e5d7839a450e8cc437fb0544c8644318091919866e7487808401286d1a8401c9c38083f072438465f1b04b98546974616e2028746974616e6275696c6465722e78797a29a0779dc364d9d6a00d14d96155607a69ebd98644bbc9368f18cbfe5ea8a24151af880000000000000000850e557a89f8a0eab68f95d43cd100338e402d1bc7da630bbaf1187ae071828ef7603140485262", "db672c41cfd47c84ddb478ffde5a09b76964f77dceca0e62bdf719c965d73e7f", 19426586, 17),
    // mainnet block 19426587, 20 fields
    ("f9025fa0db672c41cfd47c84ddb478ffde5a09b76964f77dceca0e62bdf719c965d73e7fa01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794dae56d85ff707b3d19427f23d8b03b7b76da1006a0bd33ab68095087d81beb810b3f5d0b16050b3f798ae3978e440bab048dd78992a020cbdd2cd6113eb72dade6be7ec18fe6a7167a8a0af912a2171af909a8cda9f6a059c3691e83e0ddeafeedd07f5e30850cc6c963e85327aa1201fbe1f731ff3dbcb901000021000000000001080801008000320000000060000000000005000080c200040000100000006002440409000000010402011000890200000a201000042800440442148c0100208408004009012000200000040801644808800000600029068004012001020000002510000000020900c8122010020284000080021006000101000000401810621c0040000000001010000004800100404808000640255000002201000010002000000040c0000000000400a004000c0000884000304e00202400100402000000004204000004041008005600001000001000000003015030120012280000022020910040429204408020009000000010120000400000000400808401286d1b8401c9c380832830cd8465f1b05799d883010d0e846765746888676f312e32312e37856c696e7578a02617b147c1b3cf43a28d08d508ab2d8860c6cf40da58837676cfaaf4f9e07f62880000000000000000850e6ca77a30a06c119891018ed3a43d04197a8eb94d85f287304b8ace21b08e9f68cbd2f8de618080a0b35bb80bc5f4e3d8f19b62f6274add24dca334db242546c3024403027aaf6412", "f8e2f40d98fe5862bc947c8c83d34799c50fb344d7445d020a8a946d891b62ee", 19426587, 20),
    // mainnet block 22431083, 20 fields
    ("f90265a030039c8134afcaa2c23bd3aee3f9761f998061b07a5a01d459cf123d4059608ea01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347944838b106fce9647bdf1e7877bf73ce8b0bad5f97a0ab350e0fe349aef68947ede26295f8946c34ce3af5e3ec76f4b26ddeef29c0e3a0ab7eae1336847da00fa377786f2f168cd0c347b741938fae190ed5b3090de09ea07940a22873a400617418affdbd9ee943fbd48821df4ccf0a0b2f4e63d73bc25db90100d3afd8566102155832975020b48073834341d52b4c09d0a8098131c16422990970224700a1080815847e19c0d81201708604ea08dc10286913a16561d9a68003c4a48b080440cd39a90b4ae9104f1477a180da11834508e00d10b4528dac81035d6a0004eb714a627883d8423c22ad7cb2088dc6d74a05b21018f0f4c98ab40000685d198c62e02450413519022401205c501e91dd30d13884296ae003bc10ea9341827831622903425db6a299d4e48b4c6acca6242804014f6a856723a8486dc8a1084f20089e8210dc86100862380015362e62e53c14554a042447c9152892b47ba0510225280a0376170832111de20f29dca0130c15c520ab9cbcc158932780840156456b840224c7ad840224ba0284681b304b98546974616e2028746974616e6275696c6465722e78797a29a080b23a2aece07ff94767c428427d8abc33535c1ea00c51cd5580683c9d55a8d3880000000000000000844b239a47a02c5d8a3b08b45f1de95810016e5f8d53797cc3d668f42acde3147f7d75e4d2c2830a00008403040000a0c979d8191d9bfacc9a167a16c770424e00202206ff928615b9f66fe7b19bb11c", "28fb2c1d988435955e569451c6ad772f7fb5e61cddd7463c7b60e933ed5ff237", 22431083, 20),
    // mainnet block 22431084, 21 fields
    ("f90286a028fb2c1d988435955e569451c6ad772f7fb5e61cddd7463c7b60e933ed5ff237a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794e688b84b23f322a994a53dbf8e15fa82cdb71127a049d29cd525c7a9f4a33c1e2debc7529f24757c81f689b7276b70018333761b53a06522a2eba58778c64f0facee1378ddcdb1b5927285f461f9a8314c1b5fe1e5b1a0f2260e554d7827e222789d9851f5f8a8a9bc78b1e81ea68da7314622f049924bb901001c2d14628013080620b50320a0885ae80185204a6c4841040101d009c41060fb05358520a00d00a540113a514a9e511c83350a088c22223c9281008042a800c40620120e024a19384a006b8856d324a4f0067931056c0d2c1d1072db844081406c4403ade3688228ef2e3ac201984e860e0163601130a7d2032d269401d9314008a8c14f4340130c4859105c0381a30d011902f175982858ad3c30fba23c55fa4b40003aa5c1688b4911a2e09c84e4213436420d50568100001d44080c8001d900a51c6252d429938181c431a0080b17c9342866c40c14d700853586c59a291632736c124b23800a00c6060c25d17e68a5301070438916505419a0550429469d80840156456c84022550dd839d8f6384681b305799d883010f0b846765746888676f312e32342e32856c696e7578a0ef1ed97e3e0205c73f287f22c5900944da077daaadad17f57355fe7705cf3b0588000000000000000084548795d3a0c4f495225a2ac0cd4052c3493b36e96d0efe46eb0650ed124a9627f1badcc935831200008403020000a0947d22746be643f1428031a9ab7c58776ca54e461903bb5e4ba8a73448552967a0e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "50c8cab760b2948349c590461b166773c45d8f4858cccf5a43025ab2960152e8", 22431084, 21),
    // mainnet block 26718482, 21 fields
    ("f90288a0595f66da18e6c4f87d93bbb9f7094faf49ee894fccaaf339198f0f58432b6206a01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794fb74767c1ce1aada0a0e114441173b57f8c1571ba0051fb44f0510f3abbbbde2cc1898a748e6b3a4f4bca43040a6a0993df79fc6eca0a8ab6c7e790cc1eab8a3e6148366b4e303f34f693716dac56d24308d6b39ff8ca09cec75fb0fc7e485eef9e8bb3288a3ed8306573294df61e0477efd508863e7eab90100bf7ffffd55775ff7ffedfffffffffa5fffff7adfefb7dfffdffffbff7ffffebfff7ffffff7ecfb6fefffffeffdff3ffff7ffffffffffffffffffffd7dffbff95ffbf7b7feffad7ff7dfbefebffffffe7fdffab7f7ffffbffaffffff7fedffff7dffbdff7fffedbffffffffe7dfffdddbfabf6fbcffffcffdf7efef3fffffff7fde3ffb7ffffffffffffffefff7adefffb7fbfefffdffdffbfffefffffffe7f77ebffbdf7f3fffede7dff7fedfcfffcfdfff7bef7f1fffdebfbfbffffdffffdbffbfd7ffbfbfbffffffdfbffbffffefeffff7ffeffbfeeffffffff76efbd77fcfff5feefbf77fffffffff7fefedffff78fffffffffddffffdbffffffefefcf5ff80840197b11284039386c7840269c5e7846b306def9a457572656b612028657572656b616275696c6465722e78797a29a03ba58d8db1cff9e00eeba094c9d22bf9bc7789c2486fbdc2e93a7902fa9cee2f8800000000000000008402c23afca047ea27d69311663712d3f3c7d00ed290d2dbb6c4d7f6e532f80b0b756eb2bc1e831a0000840a5aed03a04d67e4cfebb5860189c014b86a7ff0f1f73e8b1754896ff77ccda1d5fba1005fa0e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "6ef1f80c3b87712b38b7df2cd12deed474560e7c9e1b7eba796569c0a9d3cf7d", 26718482, 21),
    // mainnet block 26718483, 21 fields
    ("f90288a06ef1f80c3b87712b38b7df2cd12deed474560e7c9e1b7eba796569c0a9d3cf7da01dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d4934794fb74767c1ce1aada0a0e114441173b57f8c1571ba0f055656e76963214a45cd24d884e7a4b07852fccb038a4915a8768657a22c18ea02d1ca9de7f045145ea5d18b38b508f31b7c3dbf431386dd12a0e1dd93e27293fa0096f7835e96d6bf1019cabb696cda3b2b3acfbc01bef0d1ac4c7ed008b95e30fb9010023bebbf17d458f357182e54dc74fd5b5597a25d7d52894238e9d97cf2fa51fbf655c34422a3c9fe5af199f43430f19dcfed9f22eeeb7edd5bad58a5bd765721e5cae4e29dfd44ff848232e89ff79a7e1156311ed9757e8a890525f349aeda195d84a0f5df75febbb906ee8c327e00be6bbeba7f98d2c7e0035876b31fd9b2efd8a7d384f0102436d7842594e88b45fe29366058551431ffc74b025c6e7d854557b7594e27c37676b424558ef390beeee5fc759446acda9ab8b5c5a485b77a447fa9968bbf9cf53d76be7f65e5cffd5a771ff6fcb9c8f221da36d105e722279e0fa7daef99db3f59240cb3f7f1394f752cffbc822c598d6dd4d50b5fd2c10f23c80840197b113840393870084011ab5d1846b306dfb9a457572656b612028657572656b616275696c6465722e78797a29a08f861976d590e0162f9e844f59a3b078ffcb38defb511349c8ff1c6b12c8507d8800000000000000008402e11687a0e3c7a157a2374bb8510eb49533f6a3a2c1726f486ed8afed4d4fc4aa86cf462183100000840a6397ada01d7b5a64edfa418a352101297c723ce14e913e5e1aaf598df20f64fde322e93ca0e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "78a8a01b22dd3b0d9ac4961759de58b2914169034f55c65196337b99c6953265", 26718483, 21),
];

fn mainnet(number: u64) -> EthHeader {
    let v = MAINNET_HEADERS
        .iter()
        .find(|v| v.2 == number)
        .expect("vector");
    EthHeader::decode(&hx(v.0)).expect("decode mainnet header")
}

// ---------------------------------------------------------------- golden headers

#[test]
fn real_mainnet_headers_decode_reencode_and_hash() {
    assert!(MAINNET_HEADERS.len() >= 14);
    let mut seen_counts = Vec::new();
    for (raw, hash, number, fields) in MAINNET_HEADERS {
        let bytes = hx(raw);
        let hd = EthHeader::decode(&bytes).expect("decode");
        assert_eq!(hd.encode(), bytes, "round trip block {number}");
        assert_eq!(hd.raw(), &bytes[..]);
        assert_eq!(hd.block_hash(), h32(hash), "hash block {number}");
        assert_eq!(hd.number, *number);
        assert_eq!(hd.field_count(), *fields, "fields block {number}");
        if !seen_counts.contains(fields) {
            seen_counts.push(*fields);
        }
    }
    seen_counts.sort();
    assert_eq!(seen_counts, vec![15, 16, 17, 20, 21]);
    let g = mainnet(0);
    assert_eq!(
        hex::encode(g.block_hash()),
        "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
    );
    assert_eq!(g.receipts_root, EMPTY_TRIE_ROOT);
    assert_eq!(keccak256(&[0x80]), EMPTY_TRIE_ROOT);
    assert!(mainnet(12965000).base_fee_per_gas.is_some());
    assert!(mainnet(3).base_fee_per_gas.is_none());
    assert!(mainnet(17034870).withdrawals_root.is_some());
    assert!(mainnet(19426587).parent_beacon_block_root.is_some());
    assert!(mainnet(22431084).requests_hash.is_some());
    assert!(mainnet(26718483).requests_hash.is_some());
}

#[test]
fn real_mainnet_headers_link_to_their_parents() {
    for (child, parent) in [
        (1, 0),
        (2, 1),
        (3, 2),
        (15537394, 15537393),
        (17034870, 17034869),
        (19426587, 19426586),
        (22431084, 22431083),
        (26718483, 26718482),
    ] {
        let c = mainnet(child);
        let p = mainnet(parent);
        assert_eq!(c.parent_hash, p.block_hash(), "block {child}");
        assert_eq!(c.number, p.number + 1);
    }
    let mut chain = EthHeaderChain::new(EthChainConfig::new(mainnet(0), 3)).unwrap();
    for n in [1, 2, 3] {
        chain.insert_header(mainnet(n)).unwrap();
    }
    assert_eq!(chain.best_number(), 3);
    assert_eq!(chain.confirmations(&mainnet(0).block_hash()).unwrap(), 4);
    assert_eq!(chain.confirmations(&mainnet(1).block_hash()).unwrap(), 3);
    assert!(chain.is_confirmed(&mainnet(1).block_hash()));
    assert!(!chain.is_confirmed(&mainnet(2).block_hash()));

    let mut merge = EthHeaderChain::new(EthChainConfig::new(mainnet(15537393), 2)).unwrap();
    merge.insert_header(mainnet(15537394)).unwrap();
    assert_eq!(merge.best_number(), 15537394);
}

#[test]
fn header_rejects_bad_field_counts_and_trailing_bytes() {
    let g = hx(MAINNET_HEADERS[0].0);
    let mut trailing = g.clone();
    trailing.push(0);
    assert_eq!(
        EthHeader::decode(&trailing),
        Err(LampEthError::RlpTrailingBytes)
    );
    // Rebuild genesis as an 18-field list by appending three empty strings.
    let item = decode(&g).unwrap();
    let mut fields: Vec<Vec<u8>> = item.as_list().unwrap().iter().map(|f| f.encode()).collect();
    for _ in 0..3 {
        fields.push(encode_bytes(&[]));
    }
    let bad = encode_list(&fields);
    assert_eq!(
        EthHeader::decode(&bad),
        Err(LampEthError::HeaderFieldCount { got: 18 })
    );
    // Nonce must be exactly 8 bytes.
    let mut fields: Vec<Vec<u8>> = item.as_list().unwrap().iter().map(|f| f.encode()).collect();
    fields[14] = encode_bytes(&[0u8; 7]);
    assert!(EthHeader::decode(&encode_list(&fields)).is_err());
}

// ---------------------------------------------------------------- RLP

#[test]
fn rlp_known_encodings() {
    assert_eq!(encode_bytes(b"dog"), hx("83646f67"));
    assert_eq!(
        encode_list(&[encode_bytes(b"cat"), encode_bytes(b"dog")]),
        hx("c88363617483646f67")
    );
    assert_eq!(encode_bytes(&[]), vec![0x80]);
    assert_eq!(encode_list(&[]), vec![0xc0]);
    assert_eq!(encode_bytes(&[0x0f]), vec![0x0f]);
    assert_eq!(encode_u64(0), vec![0x80]);
    assert_eq!(encode_u64(15), vec![0x0f]);
    assert_eq!(encode_u64(1024), hx("820400"));
    assert_eq!(encode_bytes(&[0u8; 56]), {
        let mut v = hx("b838");
        v.extend_from_slice(&[0u8; 56]);
        v
    });
    assert_eq!(
        decode(&hx("83646f67")).unwrap(),
        RlpItem::Bytes(b"dog".to_vec())
    );
    assert_eq!(decode_u64(&decode(&hx("820400")).unwrap()).unwrap(), 1024);
}

#[test]
fn rlp_rejects_non_canonical_and_malformed() {
    // non-canonical single byte
    assert_eq!(
        decode(&[0x81, 0x00]),
        Err(LampEthError::RlpNonCanonicalSingleByte)
    );
    assert_eq!(
        decode(&[0x81, 0x7f]),
        Err(LampEthError::RlpNonCanonicalSingleByte)
    );
    assert_eq!(decode(&[0x81, 0x80]).unwrap(), RlpItem::Bytes(vec![0x80]));
    // long-form short string / list
    assert_eq!(
        decode(&[0xb8, 0x01, 0x55]),
        Err(LampEthError::RlpLongFormForShortPayload)
    );
    assert_eq!(
        decode(&[0xf8, 0x01, 0xc0]),
        Err(LampEthError::RlpLongFormForShortPayload)
    );
    // leading zero in length
    let mut lz = vec![0xb9, 0x00, 0x38];
    lz.extend_from_slice(&[0u8; 56]);
    assert_eq!(decode(&lz), Err(LampEthError::RlpLeadingZeroInLength));
    // truncated
    assert_eq!(decode(&[0x83, 0x01]), Err(LampEthError::RlpTruncated));
    assert_eq!(decode(&[0xb8]), Err(LampEthError::RlpTruncated));
    assert_eq!(decode(&[]), Err(LampEthError::RlpTruncated));
    assert_eq!(decode(&[0xc2, 0x01]), Err(LampEthError::RlpTruncated));
    // trailing bytes
    assert_eq!(decode(&[0x01, 0x02]), Err(LampEthError::RlpTrailingBytes));
    // oversize
    let limits = DecodeLimits {
        max_input: 4,
        max_depth: 8,
    };
    assert_eq!(
        decode_with_limits(&[0x85, 1, 2, 3, 4], &limits),
        Err(LampEthError::RlpOversize { got: 5, max: 4 })
    );
    // depth
    let mut deep = vec![0xc0];
    for _ in 0..4 {
        let mut n = vec![0xc0 + deep.len() as u8];
        n.extend_from_slice(&deep);
        deep = n;
    }
    let shallow = DecodeLimits {
        max_input: 100,
        max_depth: 2,
    };
    assert_eq!(
        decode_with_limits(&deep, &shallow),
        Err(LampEthError::RlpDepthExceeded)
    );
    assert!(decode(&deep).is_ok());
    // integers with leading zeros
    assert_eq!(
        decode_u64(&decode(&[0x82, 0x00, 0x01]).unwrap()),
        Err(LampEthError::RlpLeadingZeroInInteger)
    );
    assert_eq!(decode_u64(&decode(&[0x80]).unwrap()), Ok(0));
}

// ---------------------------------------------------------------- chain helpers

fn child_of(parent: &EthHeader, tag: u8) -> EthHeader {
    let mut c = parent.clone();
    c.parent_hash = parent.block_hash();
    c.number = parent.number + 1;
    c.timestamp = parent.timestamp + 12;
    c.extra_data = vec![tag];
    EthHeader::decode(&c.encode()).expect("child header")
}

fn grandchild_branch(parent: &EthHeader, tag: u8) -> EthHeader {
    child_of(parent, tag)
}

// ---------------------------------------------------------------- chain

#[test]
fn chain_linkage_rules() {
    let g = mainnet(0);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g.clone(), 2)).unwrap();
    let a = child_of(&g, 1);
    chain.insert_header(a.clone()).unwrap();
    assert_eq!(
        chain.insert_header(a.clone()),
        Err(LampEthError::DuplicateHeader)
    );

    let mut orphan = child_of(&a, 2);
    orphan.parent_hash = [0x55; 32];
    let orphan = EthHeader::decode(&orphan.encode()).unwrap();
    assert_eq!(
        chain.insert_header(orphan),
        Err(LampEthError::UnknownParent)
    );

    let mut skip = child_of(&a, 3);
    skip.number = a.number + 2;
    let skip = EthHeader::decode(&skip.encode()).unwrap();
    assert_eq!(chain.insert_header(skip), Err(LampEthError::BadBlockNumber));

    let mut stale = child_of(&a, 4);
    stale.timestamp = a.timestamp;
    let stale = EthHeader::decode(&stale.encode()).unwrap();
    assert_eq!(
        chain.insert_header(stale),
        Err(LampEthError::TimestampNotIncreasing)
    );

    assert!(EthHeaderChain::new(EthChainConfig::new(g, 0)).is_err());
}

#[test]
fn chain_confirmation_depth_against_w_eth() {
    let g = mainnet(0);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g.clone(), 3)).unwrap();
    let b1 = child_of(&g, 1);
    let b2 = child_of(&b1, 1);
    chain.insert_header(b1.clone()).unwrap();
    chain.insert_header(b2.clone()).unwrap();
    // b1 has 2 confirmations < 3
    assert_eq!(chain.confirmations(&b1.block_hash()).unwrap(), 2);
    assert!(!chain.is_confirmed(&b1.block_hash()));
    let b3 = child_of(&b2, 1);
    chain.insert_header(b3.clone()).unwrap();
    assert_eq!(chain.confirmations(&b1.block_hash()).unwrap(), 3);
    assert!(chain.is_confirmed(&b1.block_hash()));
    assert!(!chain.is_confirmed(&b2.block_hash()));
}

#[test]
fn chain_reorg_rollback_orphan_and_tie_break() {
    let g = mainnet(0);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g.clone(), 1)).unwrap();
    let a1 = child_of(&g, 1);
    let a2 = child_of(&a1, 1);
    chain.insert_header(a1.clone()).unwrap();
    chain.insert_header(a2.clone()).unwrap();

    // Competing branch from genesis: b1, b2, b3 becomes longer and rolls back a1, a2.
    let b1 = child_of(&g, 2);
    let b2 = child_of(&b1, 2);
    let b3 = child_of(&b2, 2);
    let o = chain.insert_header(b1.clone()).unwrap();
    assert!(!o.new_best);
    assert_eq!(chain.status(&b1.block_hash()), HeaderStatus::Orphaned);
    chain.insert_header(b2.clone()).unwrap();
    assert_eq!(chain.best_tip(), a2.block_hash());
    let o = chain.insert_header(b3.clone()).unwrap();
    assert!(o.new_best && o.reorg);
    assert!(o.rolled_back.contains(&a1.block_hash()));
    assert!(o.rolled_back.contains(&a2.block_hash()));
    assert_eq!(chain.status(&a1.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(chain.status(&a2.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(chain.status(&b3.block_hash()), HeaderStatus::Active);
    assert_eq!(
        chain.confirmations(&a2.block_hash()),
        Err(LampEthError::HeaderNotActive)
    );

    // Equal-height tie-break: smaller block hash wins, independent of arrival order.
    let g = mainnet(0);
    let x = child_of(&g, 10);
    let y = child_of(&g, 11);
    let (small, large) = if x.block_hash() < y.block_hash() {
        (x.clone(), y.clone())
    } else {
        (y.clone(), x.clone())
    };
    let mut c1 = EthHeaderChain::new(EthChainConfig::new(g.clone(), 1)).unwrap();
    c1.insert_header(large.clone()).unwrap();
    c1.insert_header(small.clone()).unwrap();
    let mut c2 = EthHeaderChain::new(EthChainConfig::new(g.clone(), 1)).unwrap();
    c2.insert_header(small.clone()).unwrap();
    c2.insert_header(large.clone()).unwrap();
    assert_eq!(c1.best_tip(), small.block_hash());
    assert_eq!(c2.best_tip(), small.block_hash());
    assert_eq!(c1.status(&large.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(c2.status(&large.block_hash()), HeaderStatus::Orphaned);
    let _ = grandchild_branch;
}

// ---------------------------------------------------------------- trie builder (tests only)

#[derive(Clone, Debug)]
enum TNode {
    Empty,
    Leaf(Vec<u8>, Vec<u8>),
    Ext(Vec<u8>, Box<TNode>),
    Branch(Box<[TNode; 16]>, Option<Vec<u8>>),
}

fn nibbles(b: &[u8]) -> Vec<u8> {
    let mut n = Vec::new();
    for x in b {
        n.push(x >> 4);
        n.push(x & 0x0f);
    }
    n
}

fn hp(path: &[u8], leaf: bool) -> Vec<u8> {
    let odd = path.len() % 2 == 1;
    let flag = (if leaf { 2u8 } else { 0u8 }) + (if odd { 1u8 } else { 0u8 });
    let mut all = vec![flag];
    if !odd {
        all.push(0);
    }
    all.extend_from_slice(path);
    all.chunks(2).map(|c| (c[0] << 4) | c[1]).collect()
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn empty_branch() -> Box<[TNode; 16]> {
    Box::new(std::array::from_fn(|_| TNode::Empty))
}

fn insert(node: TNode, path: &[u8], value: &[u8]) -> TNode {
    match node {
        TNode::Empty => TNode::Leaf(path.to_vec(), value.to_vec()),
        TNode::Leaf(lp, lv) => {
            if lp == path {
                return TNode::Leaf(lp, value.to_vec());
            }
            let cp = common_prefix(&lp, path);
            let mut br = empty_branch();
            let put = |rest_of: &[u8], full: &[u8], val: &[u8], br: &mut [TNode; 16]| {
                if rest_of.is_empty() {
                    unreachable!()
                } else {
                    let idx = rest_of[0] as usize;
                    br[idx] = if rest_of.len() == 1 {
                        TNode::Leaf(Vec::new(), val.to_vec())
                    } else {
                        TNode::Leaf(rest_of[1..].to_vec(), val.to_vec())
                    };
                }
                let _ = full;
            };
            let mut branch_value = None;
            if cp == lp.len() {
                branch_value = Some(lv.clone());
                let rest = &path[cp..];
                let idx = rest[0] as usize;
                br[idx] = TNode::Leaf(rest[1..].to_vec(), value.to_vec());
            } else if cp == path.len() {
                branch_value = Some(value.to_vec());
                let rest = &lp[cp..];
                let idx = rest[0] as usize;
                br[idx] = TNode::Leaf(rest[1..].to_vec(), lv.clone());
            } else {
                put(&lp[cp..], &lp, &lv, &mut br);
                put(&path[cp..], path, value, &mut br);
            }
            let branch = TNode::Branch(br, branch_value);
            if cp == 0 {
                branch
            } else {
                TNode::Ext(lp[..cp].to_vec(), Box::new(branch))
            }
        }
        TNode::Ext(ep, child) => {
            let cp = common_prefix(&ep, path);
            if cp == ep.len() {
                return TNode::Ext(ep, Box::new(insert(*child, &path[cp..], value)));
            }
            let mut br = empty_branch();
            let mut branch_value = None;
            // remainder of extension
            let ext_rest = &ep[cp..];
            let sub = if ext_rest.len() == 1 {
                *child
            } else {
                TNode::Ext(ext_rest[1..].to_vec(), child)
            };
            br[ext_rest[0] as usize] = sub;
            if cp == path.len() {
                branch_value = Some(value.to_vec());
            } else {
                let rest = &path[cp..];
                br[rest[0] as usize] = TNode::Leaf(rest[1..].to_vec(), value.to_vec());
            }
            let branch = TNode::Branch(br, branch_value);
            if cp == 0 {
                branch
            } else {
                TNode::Ext(ep[..cp].to_vec(), Box::new(branch))
            }
        }
        TNode::Branch(mut br, bv) => {
            if path.is_empty() {
                return TNode::Branch(br, Some(value.to_vec()));
            }
            let idx = path[0] as usize;
            let child = std::mem::replace(&mut br[idx], TNode::Empty);
            br[idx] = insert(child, &path[1..], value);
            TNode::Branch(br, bv)
        }
    }
}

fn node_ref(node: &TNode) -> Vec<u8> {
    match node {
        TNode::Empty => encode_bytes(&[]),
        _ => {
            let enc = encode_node(node);
            if enc.len() < 32 {
                enc
            } else {
                encode_bytes(&keccak256(&enc))
            }
        }
    }
}

fn encode_node(node: &TNode) -> Vec<u8> {
    match node {
        TNode::Empty => encode_bytes(&[]),
        TNode::Leaf(p, v) => encode_list(&[encode_bytes(&hp(p, true)), encode_bytes(v)]),
        TNode::Ext(p, c) => encode_list(&[encode_bytes(&hp(p, false)), node_ref(c)]),
        TNode::Branch(br, v) => {
            let mut items: Vec<Vec<u8>> = br.iter().map(node_ref).collect();
            items.push(encode_bytes(v.as_deref().unwrap_or(&[])));
            encode_list(&items)
        }
    }
}

struct Trie {
    root: TNode,
}

impl Trie {
    fn new() -> Trie {
        Trie { root: TNode::Empty }
    }
    fn put(&mut self, key: &[u8], value: &[u8]) {
        let root = std::mem::replace(&mut self.root, TNode::Empty);
        self.root = insert(root, &nibbles(key), value);
    }
    fn root_hash(&self) -> Hash32 {
        keccak256(&encode_node(&self.root))
    }
    fn inline_nodes_on_path(&self, key: &[u8]) -> usize {
        self.proof(key).iter().filter(|n| n.len() < 32).count()
    }
    fn proof(&self, key: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let path = nibbles(key);
        let mut pos = 0;
        let mut node = &self.root;
        loop {
            match node {
                TNode::Empty => return out,
                TNode::Leaf(p, _) => {
                    out.push(encode_node(node));
                    let _ = p;
                    return out;
                }
                TNode::Ext(p, c) => {
                    out.push(encode_node(node));
                    if path.len() < pos + p.len() || path[pos..pos + p.len()] != p[..] {
                        return out;
                    }
                    pos += p.len();
                    node = c;
                }
                TNode::Branch(br, _) => {
                    out.push(encode_node(node));
                    if pos == path.len() {
                        return out;
                    }
                    let idx = path[pos] as usize;
                    pos += 1;
                    node = &br[idx];
                }
            }
        }
    }
}

// ---------------------------------------------------------------- receipts

fn encode_log(log: &Log) -> Vec<u8> {
    let topics: Vec<Vec<u8>> = log.topics.iter().map(|t| encode_bytes(t)).collect();
    encode_list(&[
        encode_bytes(&log.address),
        encode_list(&topics),
        encode_bytes(&log.data),
    ])
}

fn encode_receipt(tx_type: Option<u8>, status_ok: bool, logs: &[Log]) -> Vec<u8> {
    let logs_enc: Vec<Vec<u8>> = logs.iter().map(encode_log).collect();
    let body = encode_list(&[
        if status_ok {
            vec![0x01]
        } else {
            encode_bytes(&[])
        },
        encode_u64(21000),
        encode_bytes(&[0u8; 256]),
        encode_list(&logs_enc),
    ]);
    match tx_type {
        None => body,
        Some(t) => {
            let mut v = vec![t];
            v.extend_from_slice(&body);
            v
        }
    }
}

const EMITTER: [u8; 20] = [0xab; 20];
const TOPIC0: Hash32 = [0xcd; 32];

fn stamp_log(index: u64, checkpoint: u64, root: u8, verdict: StampVerdict) -> Log {
    Log {
        address: EMITTER,
        topics: vec![TOPIC0],
        data: encode_stamp_payload(&DemiurgeStamp {
            version: 1,
            verdict,
            position: Position {
                demiurge_index: index,
                checkpoint,
            },
            root: [root; 32],
        }),
    }
}

fn config() -> StampConfig {
    StampConfig {
        emitter_contract: EMITTER,
        stamp_topic0: TOPIC0,
    }
}

/// Receipts trie with 20 receipts: legacy and typed, with a stamp at index 3.
fn receipt_trie() -> (Trie, Vec<Vec<u8>>) {
    let mut receipts = Vec::new();
    for i in 0..20u64 {
        let logs = if i == 3 || i == 5 {
            vec![stamp_log(7, 0, 0x11, StampVerdict::Valid)]
        } else {
            vec![]
        };
        let ty = match i % 3 {
            0 => None,
            1 => Some(1),
            _ => Some(2),
        };
        receipts.push(encode_receipt(ty, true, &logs));
    }
    let mut t = Trie::new();
    for (i, r) in receipts.iter().enumerate() {
        t.put(&index_key(i as u64), r);
    }
    (t, receipts)
}

#[test]
fn hex_prefix_strictness() {
    assert_eq!(
        decode_hex_prefix(&[0x00, 0x12]).unwrap(),
        (false, vec![1, 2])
    );
    assert_eq!(
        decode_hex_prefix(&[0x1a, 0xbc]).unwrap(),
        (false, vec![0x0a, 0x0b, 0x0c])
    );
    assert_eq!(decode_hex_prefix(&[0x20]).unwrap(), (true, vec![]));
    assert_eq!(decode_hex_prefix(&[0x3f]).unwrap(), (true, vec![0x0f]));
    assert!(decode_hex_prefix(&[0x01, 0x12]).is_err());
    assert!(decode_hex_prefix(&[0x40]).is_err());
    assert!(decode_hex_prefix(&[]).is_err());
}

#[test]
fn mpt_receipt_proofs_legacy_and_typed() {
    let (t, receipts) = receipt_trie();
    let root = t.root_hash();
    let mut saw_multi_node = false;
    for (i, r) in receipts.iter().enumerate() {
        let proof = t.proof(&index_key(i as u64));
        if proof.len() > 1 {
            saw_multi_node = true;
        }
        let got = verify_receipt_proof(&root, i as u64, &proof).expect("proof");
        assert_eq!(&got, r, "receipt {i}");
        let rec = decode_receipt(&got).unwrap();
        if i == 3 {
            assert_eq!(rec.logs.len(), 1);
            assert_eq!(rec.status, ReceiptStatus::Status(true));
        }
    }
    assert!(saw_multi_node, "trie should need branch/extension paths");
    // Receipts are large, so their nodes are hash-referenced. A trie of short values has
    // child nodes under 32 bytes, which parents store inline; proofs include those nodes.
    let mut small = Trie::new();
    for i in 0..20u64 {
        small.put(&index_key(i), &[i as u8 + 1]);
    }
    let inline: usize = (0..20u64)
        .map(|i| small.inline_nodes_on_path(&index_key(i)))
        .sum();
    assert!(inline > 0, "trie should exercise inline child nodes");
    for i in 0..20u64 {
        let proof = small.proof(&index_key(i));
        assert_eq!(
            verify_receipt_proof(&small.root_hash(), i, &proof).unwrap(),
            vec![i as u8 + 1]
        );
    }
    // typed and legacy both present
    assert!(decode_receipt(&receipts[1]).unwrap().tx_type == Some(1));
    assert!(decode_receipt(&receipts[0]).unwrap().tx_type.is_none());

    // proof list encoding round trip
    let proof = t.proof(&index_key(3));
    let enc = encode_list(&proof.iter().map(|n| encode_bytes(n)).collect::<Vec<_>>());
    assert_eq!(decode_proof_list(&enc).unwrap(), proof);
}

#[test]
fn mpt_rejects_wrong_index_tampering_and_extra_nodes() {
    let (t, receipts) = receipt_trie();
    let root = t.root_hash();
    let proof3 = t.proof(&index_key(3));
    // wrong index
    assert!(verify_receipt_proof(&root, 4, &proof3).is_err());
    // wrong root
    let mut bad_root = root;
    bad_root[0] ^= 1;
    assert_eq!(
        verify_receipt_proof(&bad_root, 3, &proof3),
        Err(LampEthError::MptHashMismatch)
    );
    // tampered proof node
    let mut tampered = proof3.clone();
    let last = tampered.len() - 1;
    let n = tampered[last].len() - 1;
    tampered[last][n] ^= 1;
    assert!(verify_receipt_proof(&root, 3, &tampered).is_err());
    // extra node
    let mut extra = proof3.clone();
    extra.push(proof3[0].clone());
    assert_eq!(
        verify_receipt_proof(&root, 3, &extra),
        Err(LampEthError::MptExtraNodes)
    );
    // missing node
    if proof3.len() > 1 {
        let short = &proof3[..proof3.len() - 1];
        assert!(verify_receipt_proof(&root, 3, short).is_err());
    }
    // absent key
    let absent = t.proof(&index_key(50));
    assert!(verify_receipt_proof(&root, 50, &absent).is_err());
    assert!(verify_mpt_proof(&EMPTY_TRIE_ROOT, &index_key(0), &[]).is_err());
    let _ = receipts;
}

#[test]
fn receipt_decoding_rules() {
    let legacy = encode_receipt(None, true, &[]);
    assert_eq!(decode_receipt(&legacy).unwrap().tx_type, None);
    let typed = encode_receipt(Some(2), false, &[]);
    let r = decode_receipt(&typed).unwrap();
    assert_eq!(r.tx_type, Some(2));
    assert_eq!(r.status, ReceiptStatus::Status(false));
    assert!(!r.succeeded());
    let mut bad = vec![0x05];
    bad.extend_from_slice(&legacy);
    assert!(decode_receipt(&bad).is_err());
    assert!(decode_receipt(&[]).is_err());
    let mut trailing = legacy.clone();
    trailing.push(0);
    assert!(decode_receipt(&trailing).is_err());
}

// ---------------------------------------------------------------- stamps

fn header_with_receipts_root(base: &EthHeader, root: Hash32, tag: u8) -> EthHeader {
    let mut h = base.clone();
    h.receipts_root = root;
    h.extra_data = vec![tag];
    EthHeader::decode(&h.encode()).unwrap()
}

struct StampFixture {
    chain: EthHeaderChain,
    block: Hash32,
    proof: Vec<Vec<u8>>,
    receipts: Vec<Vec<u8>>,
}

fn stamp_fixture(w: u64, extra_blocks: u64) -> StampFixture {
    let (t, receipts) = receipt_trie();
    let g = mainnet(0);
    let b1 = header_with_receipts_root(&child_of(&g, 1), t.root_hash(), 9);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g, w)).unwrap();
    chain.insert_header(b1.clone()).unwrap();
    let mut tip = b1.clone();
    for i in 0..extra_blocks {
        tip = child_of(&tip, 20 + i as u8);
        chain.insert_header(tip.clone()).unwrap();
    }
    StampFixture {
        chain,
        block: b1.block_hash(),
        proof: t.proof(&index_key(3)),
        receipts,
    }
}

#[test]
fn stamp_extraction_and_verification() {
    let f = stamp_fixture(2, 1);
    let proof = StampProof {
        block_hash: f.block,
        tx_index: 3,
        proof: f.proof.clone(),
    };
    let v = methalox_lamp_eth::verify_stamp(&f.chain, &config(), &proof).unwrap();
    assert_eq!(v.stamp.position, Position::record(7));
    assert_eq!(v.stamp.root, [0x11; 32]);
    assert_eq!(v.confirmations, 2);
    assert_eq!(v.stamp.verdict, StampVerdict::Valid);

    // payload round trip
    let p = encode_stamp_payload(&v.stamp);
    assert_eq!(p.len(), 54);
    assert_eq!(decode_stamp_payload(&p).unwrap(), v.stamp);

    // insufficient confirmations
    let f1 = stamp_fixture(2, 0);
    let proof1 = StampProof {
        block_hash: f1.block,
        tx_index: 3,
        proof: f1.proof.clone(),
    };
    assert_eq!(
        methalox_lamp_eth::verify_stamp(&f1.chain, &config(), &proof1),
        Err(LampEthError::InsufficientConfirmations { have: 1, need: 2 })
    );
    let _ = f.receipts;
}

#[test]
fn stamp_rejects_wrong_contract_topic_malformed_and_seen() {
    let good = stamp_log(7, 0, 0x11, StampVerdict::Valid);
    assert!(stamp_from_logs(std::slice::from_ref(&good), &config()).is_ok());

    let mut wrong_addr = good.clone();
    wrong_addr.address = [0x01; 20];
    assert_eq!(
        stamp_from_logs(&[wrong_addr], &config()),
        Err(LampEthError::StampLogNotFound)
    );

    let mut wrong_topic = good.clone();
    wrong_topic.topics = vec![[0x02; 32]];
    assert_eq!(
        stamp_from_logs(&[wrong_topic], &config()),
        Err(LampEthError::StampLogNotFound)
    );

    let mut two_topics = good.clone();
    two_topics.topics.push([0x03; 32]);
    assert!(stamp_from_logs(&[two_topics], &config()).is_err());

    let mut short = good.clone();
    short.data.pop();
    assert!(stamp_from_logs(&[short], &config()).is_err());
    let mut long = good.clone();
    long.data.push(0);
    assert!(stamp_from_logs(&[long], &config()).is_err());
    let mut tag = good.clone();
    tag.data[0] ^= 1;
    assert!(stamp_from_logs(&[tag], &config()).is_err());

    let seen = stamp_log(7, 0, 0x11, StampVerdict::Seen);
    let (_, s) = stamp_from_logs(&[seen], &config()).unwrap();
    assert_eq!(s.verdict, StampVerdict::Seen);

    let other = stamp_log(7, 0, 0x22, StampVerdict::Valid);
    assert_eq!(
        stamp_from_logs(&[good.clone(), other], &config()),
        Err(LampEthError::StampLogsConflict)
    );
    assert!(stamp_from_logs(&[good.clone(), good], &config()).is_ok());
}

#[test]
fn stamp_seen_receipt_is_rejected_and_equivocation_is_flagged() {
    // SEEN stamp inside a confirmed receipt
    let seen_receipt = encode_receipt(Some(2), true, &[stamp_log(9, 1, 0x33, StampVerdict::Seen)]);
    let mut t = Trie::new();
    t.put(&index_key(0), &seen_receipt);
    let g = mainnet(0);
    let b1 = header_with_receipts_root(&child_of(&g, 1), t.root_hash(), 4);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g.clone(), 1)).unwrap();
    chain.insert_header(b1.clone()).unwrap();
    let p = StampProof {
        block_hash: b1.block_hash(),
        tx_index: 0,
        proof: t.proof(&index_key(0)),
    };
    assert_eq!(
        methalox_lamp_eth::verify_stamp(&chain, &config(), &p),
        Err(LampEthError::StampSaysSeen)
    );

    // equivocation: same position, different roots, in two confirmed blocks
    let r_a = encode_receipt(None, true, &[stamp_log(4, 0, 0xaa, StampVerdict::Valid)]);
    let r_b = encode_receipt(Some(2), true, &[stamp_log(4, 0, 0xbb, StampVerdict::Valid)]);
    let mut ta = Trie::new();
    ta.put(&index_key(0), &r_a);
    let mut tb = Trie::new();
    tb.put(&index_key(0), &r_b);
    let a1 = header_with_receipts_root(&child_of(&g, 1), ta.root_hash(), 5);
    let b1 = header_with_receipts_root(&child_of(&a1, 1), tb.root_hash(), 6);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g, 1)).unwrap();
    chain.insert_header(a1.clone()).unwrap();
    chain.insert_header(b1.clone()).unwrap();
    let mut log = StampLog::new();
    let pa = StampProof {
        block_hash: a1.block_hash(),
        tx_index: 0,
        proof: ta.proof(&index_key(0)),
    };
    let pb = StampProof {
        block_hash: b1.block_hash(),
        tx_index: 0,
        proof: tb.proof(&index_key(0)),
    };
    let (_, o1) = log.verify_and_record(&chain, &config(), &pa).unwrap();
    assert_eq!(o1, RecordOutcome::Accepted);
    let (_, o2) = log.verify_and_record(&chain, &config(), &pa).unwrap();
    assert_eq!(o2, RecordOutcome::Duplicate);
    let (_, o3) = log.verify_and_record(&chain, &config(), &pb).unwrap();
    match o3 {
        RecordOutcome::Equivocation { position, roots } => {
            assert_eq!(position, Position::record(4));
            assert_eq!(roots, vec![[0xaa; 32], [0xbb; 32]]);
        }
        other => panic!("expected equivocation, got {other:?}"),
    }
    assert!(log.is_equivocated(&Position::record(4)));
    assert_eq!(log.equivocated_positions(), vec![Position::record(4)]);
    assert_eq!(log.stamps_at(&Position::record(4)).len(), 3);
    assert_eq!(
        log.conflicting_roots(&Position::record(4)).unwrap().len(),
        2
    );
}

#[test]
fn stamp_rejected_after_reorg_rolls_back_inclusion_block() {
    let (t, _) = receipt_trie();
    let g = mainnet(0);
    let a1 = header_with_receipts_root(&child_of(&g, 1), t.root_hash(), 9);
    let mut chain = EthHeaderChain::new(EthChainConfig::new(g.clone(), 1)).unwrap();
    chain.insert_header(a1.clone()).unwrap();
    let proof = StampProof {
        block_hash: a1.block_hash(),
        tx_index: 3,
        proof: t.proof(&index_key(3)),
    };
    let mut log = StampLog::new();
    let (v, _) = log.verify_and_record(&chain, &config(), &proof).unwrap();
    assert!(StampLog::still_confirmed(&chain, &v));

    // longer competing branch without a1
    let c1 = child_of(&g, 3);
    let c2 = child_of(&c1, 3);
    chain.insert_header(c1).unwrap();
    chain.insert_header(c2).unwrap();
    assert_eq!(chain.status(&a1.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(
        methalox_lamp_eth::verify_stamp(&chain, &config(), &proof),
        Err(LampEthError::HeaderNotActive)
    );
    assert_eq!(log.stamps_invalidated_by_reorg(&chain).len(), 1);
    assert!(!StampLog::still_confirmed(&chain, &v));
}

// ---------------------------------------------------------------- proptests

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_rlp_round_trip_and_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let enc = encode_bytes(&bytes);
        prop_assert_eq!(decode(&enc).unwrap(), RlpItem::Bytes(bytes.clone()));
        // wrapping a single small byte in 0x81 is never canonical
        if bytes.len() == 1 && bytes[0] < 0x80 {
            prop_assert_eq!(decode(&[0x81, bytes[0]]), Err(LampEthError::RlpNonCanonicalSingleByte));
        }
    }

    #[test]
    fn prop_rlp_bit_flip_or_trailing_rejected_or_changes(bytes in proptest::collection::vec(any::<u8>(), 1..120), idx in any::<usize>(), bit in 0u8..8) {
        let enc = encode_bytes(&bytes);
        let mut flipped = enc.clone();
        let i = idx % flipped.len();
        flipped[i] ^= 1 << bit;
        if let Ok(item) = decode(&flipped) {
            // If the flipped bytes still decode canonically, they encode a different value
            // or the same bytes only if nothing changed.
            prop_assert!(item != RlpItem::Bytes(bytes) || flipped == enc);
        }
        let mut trailing = enc.clone();
        trailing.push(0x00);
        prop_assert_eq!(decode(&trailing), Err(LampEthError::RlpTrailingBytes));
    }

    #[test]
    fn prop_mpt_proofs_verify_and_bitflips_fail(n in 1usize..40, target in any::<usize>(), flip in any::<usize>()) {
        let mut t = Trie::new();
        let mut receipts = Vec::new();
        for i in 0..n {
            let r = encode_receipt(if i % 2 == 0 { None } else { Some(2) }, true, &[]);
            t.put(&index_key(i as u64), &r);
            receipts.push(r);
        }
        let root = t.root_hash();
        let i = target % n;
        let proof = t.proof(&index_key(i as u64));
        let got = verify_receipt_proof(&root, i as u64, &proof).unwrap();
        prop_assert_eq!(got, receipts[i].clone());
        if n > 1 {
            let other = (i + 1) % n;
            prop_assert!(verify_receipt_proof(&root, other as u64, &proof).is_err());
        }
        let mut bad = proof.clone();
        let node = flip % bad.len();
        let byte = (flip / 7) % bad[node].len();
        bad[node][byte] ^= 0x80;
        if bad != proof {
            prop_assert!(verify_receipt_proof(&root, i as u64, &bad).is_err());
        }
    }

    #[test]
    fn prop_insufficient_depth(w in 2u64..8, extra in 0u64..8) {
        let f = stamp_fixture(w, extra);
        let proof = StampProof { block_hash: f.block, tx_index: 3, proof: f.proof.clone() };
        let conf = 1 + extra;
        let res = methalox_lamp_eth::verify_stamp(&f.chain, &config(), &proof);
        if conf < w {
            let insufficient = matches!(res, Err(LampEthError::InsufficientConfirmations { .. }));
            prop_assert!(insufficient);
        } else {
            prop_assert!(res.is_ok());
        }
    }

    #[test]
    fn prop_equivocation_distinct_roots(a in any::<u8>(), b in any::<u8>()) {
        let g = mainnet(0);
        let r_a = encode_receipt(None, true, &[stamp_log(12, 3, a, StampVerdict::Valid)]);
        let r_b = encode_receipt(None, true, &[stamp_log(12, 3, b, StampVerdict::Valid)]);
        let mut ta = Trie::new();
        ta.put(&index_key(0), &r_a);
        let mut tb = Trie::new();
        tb.put(&index_key(0), &r_b);
        let a1 = header_with_receipts_root(&child_of(&g, 1), ta.root_hash(), 5);
        let b1 = header_with_receipts_root(&child_of(&a1, 1), tb.root_hash(), 6);
        let mut chain = EthHeaderChain::new(EthChainConfig::new(g, 1)).unwrap();
        chain.insert_header(a1.clone()).unwrap();
        chain.insert_header(b1.clone()).unwrap();
        let mut log = StampLog::new();
        let pa = StampProof { block_hash: a1.block_hash(), tx_index: 0, proof: ta.proof(&index_key(0)) };
        let pb = StampProof { block_hash: b1.block_hash(), tx_index: 0, proof: tb.proof(&index_key(0)) };
        log.verify_and_record(&chain, &config(), &pa).unwrap();
        let (_, o) = log.verify_and_record(&chain, &config(), &pb).unwrap();
        if a == b {
            prop_assert_eq!(o, RecordOutcome::Duplicate);
            let eq = log.is_equivocated(&Position { demiurge_index: 12, checkpoint: 3 });
            prop_assert!(!eq);
        } else {
            let is_eq = matches!(o, RecordOutcome::Equivocation { .. });
            prop_assert!(is_eq);
            let eq = log.is_equivocated(&Position { demiurge_index: 12, checkpoint: 3 });
            prop_assert!(eq);
        }
    }
}
// יְהֹוָה יִרְאֶה
