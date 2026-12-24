package com.kraftwerk.studio

import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import java.util.concurrent.Executors

/** The apps with a launcher icon, to pick one to open in Studio. */
class AppsDialog(context: Context, private val chosen: (ApplicationInfo) -> Unit) :
    Dialog(context, R.style.Studio) {

    private class Item(val app: ApplicationInfo, val label: String, var icon: Drawable? = null)

    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var all = listOf<Item>()
    private var shown = listOf<Item>()

    private fun dp(n: Int) = (n * context.resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val filter = EditText(context).apply {
            hint = context.getString(R.string.filter_apps)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence, a: Int, b: Int, c: Int) = Unit
                override fun onTextChanged(s: CharSequence, a: Int, b: Int, c: Int) = Unit
                override fun afterTextChanged(s: Editable) = show(s.toString())
            })
        }
        val list = ListView(context).apply {
            adapter = this@AppsDialog.adapter
            setOnItemClickListener { _, _, i, _ ->
                dismiss()
                chosen(shown[i].app)
            }
        }
        val column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            isFocusableInTouchMode = true // no keyboard before the filter is tapped
            addView(filter, LinearLayout.LayoutParams.MATCH_PARENT, dp(56))
            addView(list, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
            setOnApplyWindowInsetsListener { v, insets ->
                val i = insets.getInsets(WindowInsets.Type.systemBars() or
                    WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                v.setPadding(i.left + dp(8), i.top, i.right + dp(8), i.bottom)
                WindowInsets.CONSUMED
            }
        }
        setContentView(column)
        setOnDismissListener { worker.shutdownNow() }
        worker.execute {
            val pm = context.packageManager
            val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val items = pm.queryIntentActivities(launcher, PackageManager.ResolveInfoFlags.of(0))
                .map { it.activityInfo.applicationInfo }.distinctBy { it.packageName }
                .map { Item(it, it.loadLabel(pm).toString()) }.sortedBy { it.label.lowercase() }
            main.post {
                all = items
                show(filter.text.toString())
            }
        }
    }

    private fun show(filter: String) {
        shown = all.filter {
            it.label.contains(filter.trim(), true) || it.app.packageName.contains(filter.trim(), true)
        }
        adapter.notifyDataSetChanged()
    }

    private val adapter = object : BaseAdapter() {
        override fun getCount() = shown.size
        override fun getItem(i: Int) = shown[i]
        override fun getItemId(i: Int) = i.toLong()

        override fun getView(i: Int, old: View?, parent: ViewGroup): View {
            val row = old as? LinearLayout ?: LinearLayout(context).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(8), dp(8), dp(8), dp(8))
                addView(ImageView(context), dp(40), dp(40))
                addView(TextView(context).apply {
                    setTextColor(context.getColor(R.color.text))
                    setPadding(dp(16), 0, 0, 0)
                })
            }
            val item = shown[i]
            val image = row.getChildAt(0) as ImageView
            row.tag = item
            image.setImageDrawable(item.icon)
            if (item.icon == null && !worker.isShutdown) worker.execute {
                val icon = item.app.loadIcon(context.packageManager)
                main.post {
                    item.icon = icon
                    if (row.tag === item) image.setImageDrawable(icon)
                }
            }
            (row.getChildAt(1) as TextView).text = "${item.label}\n${item.app.packageName}"
            return row
        }
    }
}
