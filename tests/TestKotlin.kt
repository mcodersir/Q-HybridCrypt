import qhybridcrypt.HybridCrypt
import java.io.File

fun main(args: Array<String>) {
    val root = File(args[0])
    val qhc = HybridCrypt(args[1])
    val aad = File(root, "aad").readBytes()
    val msg = File(root, "msg").readBytes()
    val plain = qhc.open(File(root, "go.xsk").readBytes(), File(root, "go.box").readBytes(), aad)
    check(plain.contentEquals(msg))
    val keys = qhc.keygen()
    val envelope = qhc.seal(keys.publicKey, msg, aad)
    check(qhc.open(keys.privateKey, envelope, aad).contentEquals(msg))
    check(runCatching { qhc.open(keys.privateKey, envelope) }.isFailure)
    check(qhc.open(keys.privateKey, qhc.seal(keys.publicKey, byteArrayOf())).isEmpty())
    File(root, "kotlin.xsk").writeBytes(keys.privateKey)
    File(root, "kotlin.box").writeBytes(envelope)
}
