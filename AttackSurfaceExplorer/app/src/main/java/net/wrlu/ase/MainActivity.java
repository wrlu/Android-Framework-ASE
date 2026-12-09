package net.wrlu.ase;

import androidx.appcompat.app.AppCompatActivity;

import android.os.Bundle;
import android.widget.TextView;

import net.wrlu.ase.databinding.ActivityMainBinding;

public class MainActivity extends AppCompatActivity {

    private ActivityMainBinding binding;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        TextView tv = binding.sampleText;
        tv.setText("AttackSurfaceExplorer (ASE)\n\n"
                + "Binder 服务可达性探针（只读）\n"
                + "通过 content://net.wrlu.ase.probe/binder_service 供 collector 探测系统 Binder 服务对普通应用的可达性。");
    }
}