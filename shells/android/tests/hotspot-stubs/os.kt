package android.os

object Build { object VERSION { var SDK_INT = 33 } }
class Looper { companion object { fun getMainLooper() = Looper() } }
class Handler(@Suppress("UNUSED_PARAMETER") looper: Looper) {
    fun postDelayed(task: Runnable, delay: Long) {
        check(delay == 20_000L && deadline == null)
        deadline = task
    }
    fun removeCallbacks(task: Runnable) { if (task === deadline) deadline = null }
    companion object { var deadline: Runnable? = null }
}
